"""Coordinate a validated semantic import into a freshly constructed tmux."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import uuid
from .binary import write_native_grids
from .memory import PROFILE_PATH, digest, require
from .validation import validate
from .state import unblob


def _write(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, 'w') as stream:
        json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        stream.write('\n')


def import_owned(context, state, resources):
    """Caller freezes producers, drains tmux, and owns final activation.

    The target server must be permitted to run under GDB for native constructor
    calls. It remains a new private instance and is never published here.
    resources: mapping from construct_owned, grid_records iterator/factory,
    exact debug_file, optional already compiled helper and compiler path.
    """
    validate(state)
    process_resources = resources.get('process_resources')
    if process_resources is not None:
        require(isinstance(process_resources, dict) and set(process_resources) == {'cwd', 'umask'},
                'Unknown tmux process resource fields')
        cwd = unblob(process_resources['cwd'])
        require(cwd is not None and cwd.startswith(b'/') and b'\0' not in cwd,
                'Tmux process CWD must be an absolute byte path')
        require(type(process_resources['umask']) is int and 0 <= process_resources['umask'] <= 0o777,
                'Tmux process umask bound')
    require(getattr(context, 'fresh_target', False), 'Semantic import requires a fresh owned target')
    require(callable(getattr(context, 'assert_owned', None)), 'A target ownership guard is required')
    context.assert_owned()
    profile = json.loads(PROFILE_PATH.read_text())
    pid = int(context.pid)
    require(digest('/proc/%d/exe' % pid) == profile['elf_sha256'], 'Target tmux ELF differs')
    debug = Path(resources['debug_file']).resolve(strict=True)
    require(digest(debug) == profile['debug_sha256'], 'Target tmux debug information differs')
    workdir = Path(context.workdir)
    require(workdir.is_absolute() and workdir.resolve(strict=True) == workdir and workdir.is_dir(),
            'Private target work directory is invalid')
    receipt = workdir / 'tmux-semantic-import.json'
    require(not receipt.exists(), 'This target has already attempted semantic hydration')
    attempt = workdir / ('tmux-import-' + uuid.uuid4().hex)
    attempt.mkdir(mode=0o700)
    _write(receipt, {'status': 'ATTEMPT_RESERVED', 'pid': pid, 'attempt': str(attempt)})
    helper = Path(resources['helper']).resolve(strict=True) if resources.get('helper') else attempt / 'grid_native.so'
    if not resources.get('helper'):
        compiler = resources.get('compiler', '/usr/bin/gcc')
        result = subprocess.run([compiler, '-shared', '-fPIC', '-O2', '-march=x86-64', '-mtune=generic',
                                 '-std=c11', '-Wall', '-Wextra', '-Werror',
                                 str(Path(__file__).with_name('grid_native.c')), '-lz', '-o', str(helper)],
                                capture_output=True, timeout=120)
        if result.returncode:
            (attempt / 'compiler.private.log').write_bytes(result.stdout + result.stderr)
            (attempt / 'compiler.private.log').chmod(0o600)
            raise RuntimeError('Native target grid helper compilation failed')
    records = resources['grid_records']
    records = records() if callable(records) else records
    order = write_native_grids(state, records, attempt / 'grids.bin.gz')
    _write(attempt / 'state.json', state)
    mapping = resources['mapping']
    require(set(mapping) == {'sessions', 'windows', 'panes', 'spawned'}, 'Native constructor mapping is incomplete')
    for plural in ['sessions', 'windows', 'panes']:
        require(set(mapping[plural]) == set(state[plural]), 'Native constructor object mapping differs')
    require(len(mapping['spawned']) == len(state['panes']), 'Native process mapping is incomplete')
    pidfd = os.pidfd_open(pid, 0)
    try:
        context.assert_owned()
        request = {'pid': pid, 'pidfd': pidfd, 'fresh_target': True,
                   'start_ticks': Path('/proc/%d/stat' % pid).read_text().rsplit(')', 1)[1].split()[19],
                   'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                   'pid_namespace': os.readlink('/proc/%d/ns/pid' % pid), 'socket': str(context.socket),
                   'state_file': str(attempt / 'state.json'), 'grid_binary': str(attempt / 'grids.bin.gz'),
                   'native_grid_readback': str(attempt / 'native-grid-readback.bin.gz'),
                   'grid_order': order, 'mapping': mapping, 'helper': str(helper),
                   'helper_sha256': digest(helper), 'debug_file': str(debug), 'report': str(attempt / 'report.json'),
                   'process_resources': process_resources}
        _write(attempt / 'request.json', request)
        environment = dict(os.environ, TMUX_SEMANTIC_REQUEST=str(attempt / 'request.json'))
        result = subprocess.run(['/usr/bin/gdb', '-nx', '-nh', '-batch', '-iex', 'set auto-load off',
                                 '-x', str(Path(__file__).with_name('native_import.gdb.py'))],
                                pass_fds=(pidfd,), env=environment, capture_output=True, timeout=600)
        (attempt / 'gdb.private.log').write_bytes(result.stdout + result.stderr)
        (attempt / 'gdb.private.log').chmod(0o600)
        require((attempt / 'report.json').is_file(), 'Native import did not publish a report')
        report = json.loads((attempt / 'report.json').read_text())
        require(result.returncode == 0 and report['status'] == 'PASS' and report.get('helper_unmapped') is True,
                'Native import failed; discard only this new target instance and inspect its private report')
        fingerprints = []
        for path in [attempt / 'grids.bin.gz', attempt / 'native-grid-readback.bin.gz']:
            with gzip.open(path, 'rb') as stream:
                fingerprints.append(hashlib.file_digest(stream, 'sha256').hexdigest())
        require(fingerprints[0] == fingerprints[1], 'Independent native grid getter differs from portable input')
        context.assert_owned()
        report.update(native_grid_getter_equal=True, grid_stream_sha256=fingerprints[0],
                      source_runtime_used=False, target_activation_performed=False,
                      report_path=str(attempt / 'report.json'))
        # Attempt reservation is updated, never reused for another import.
        receipt.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        receipt.chmod(0o600)
        return report
    finally:
        os.close(pidfd)
