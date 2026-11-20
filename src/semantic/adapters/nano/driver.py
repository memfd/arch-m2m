"""Generic owned-target GDB driver for the Nano semantic adapter (MIT)."""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import tempfile
import time
import uuid

from .adapter import ELF_SHA256, NanoError, build_plan, export_state, need, validate

CODE_FILES = ('__init__.py', 'adapter.py', 'driver.py', 'gdb_transport.py', 'worker_gdb.py',
              'layout.json', 'boundary.py', 'boundary-layout.json')


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def process(pid):
    fields = Path('/proc/%d/stat' % pid).read_text().rsplit(')', 1)[1].split()
    return {'start_ticks': fields[19], 'ppid': int(fields[1]), 'pgid': int(fields[2]),
            'sid': int(fields[3]), 'tty_nr': int(fields[4]), 'tpgid': int(fields[5])}


def capture_identity(pid):
    before = process(pid)
    executable = sha('/proc/%d/exe' % pid)
    root = os.stat('/proc/%d/root' % pid)
    result = {'pid': pid, **before, 'exe_sha256': executable,
              'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
              'namespaces': {name: os.readlink('/proc/%d/ns/%s' % (pid, name)) for name in ['pid', 'mnt', 'time']},
              'root_identity': {'dev': root.st_dev, 'ino': root.st_ino},
              'cwd': os.readlink('/proc/%d/cwd' % pid)}
    need(executable == ELF_SHA256 and process(pid) == before, 'Nano identity changed during target enrollment')
    return result


def export_live(source_guard, context):
    """Read-only entry point for an already quiesced and independently owned source."""
    source_guard.assert_owned()
    source_guard.assert_quiescent()
    need(source_guard.exe_sha256 == ELF_SHA256, 'Nano source executable is not qualified')
    pidfd = os.pidfd_open(source_guard.pid, 0)
    memory_fd = None
    try:
        identity = capture_identity(source_guard.pid)
        executable = os.stat('/proc/%d/exe' % source_guard.pid)
        mappings, bases = [], []
        for line in Path('/proc/%d/maps' % source_guard.pid).read_text().splitlines():
            fields = line.split()
            low, high = (int(x, 16) for x in fields[0].split('-'))
            if fields[1][0] == 'r':
                mappings.append((low, high))
            major, minor = (int(x, 16) for x in fields[3].split(':'))
            if (fields[2] == '00000000' and int(fields[4]) == executable.st_ino and
                    (major, minor) == (os.major(executable.st_dev), os.minor(executable.st_dev))):
                bases.append(low)
        need(len(bases) == 1, 'Nano source executable mapping is ambiguous')
        memory_fd = os.open('/proc/%d/mem' % source_guard.pid, os.O_RDONLY | os.O_CLOEXEC)

        class Memory:
            def read(self, address, size):
                need(not select.select([pidfd], [], [], 0)[0], 'Owned Nano source exited')
                need(any(low <= address and address + size <= high for low, high in mappings),
                     'Nano source read is outside a readable mapping')
                data = os.pread(memory_fd, size, address)
                need(len(data) == size, 'Short Nano source read')
                return data

        result = export_state(Memory(), bases[0], source_guard, context)
        need(capture_identity(source_guard.pid) == identity and not select.select([pidfd], [], [], 0)[0],
             'Nano source identity changed during export')
        return result
    finally:
        if memory_fd is not None:
            os.close(memory_fd)
        os.close(pidfd)


class WorkerGuard:
    """The parent authorized a fresh target; pidfd and immutable identity pin it."""
    def __init__(self, permit, run, pidfd):
        self.permit, self.run, self.pidfd = permit, Path(run), pidfd
        self.pid = permit['identity']['pid']
        self.exe_sha256 = ELF_SHA256

    def assert_owned(self):
        need(not select.select([self.pidfd], [], [], 0)[0], 'Owned Nano exited during import')
        need(capture_identity(self.pid) == self.permit['identity'], 'Nano target ownership/namespace changed')

    def assert_fresh(self):
        self.assert_owned()
        need(self.permit['phase'] == 'PARENT_AUTHORIZED_FRESH_TARGET' and
             not (self.run / 'worker-started').exists(), 'Nano worker fresh-target permit was consumed')


def write_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def import_live(state, target_guard, scratch, target_context, begin_import, *, drain=None, timeout=180):
    """Apply into a fresh target; caller must re-export/compare before activation.

    begin_import is the orchestrator's durable one-shot transaction hook. It is
    called before GDB starts, hence before any inferior call. On failure the
    target remains unqualified; the orchestrator must quarantine/retire its own
    fresh tree, never retry the partial import. This routine only terminates its
    own debugger, not a target process it does not own independently.
    """
    validate(state)
    build_plan(state, target_context)  # Validate the file/config contract before consuming freshness.
    target_guard.assert_owned()
    target_guard.assert_fresh()
    need(target_guard.exe_sha256 == ELF_SHA256, 'Nano target executable is not qualified')
    scratch = Path(scratch)
    need(scratch.is_absolute() and scratch.resolve(strict=True) == scratch and scratch.is_dir(),
         'Nano import scratch must be an existing canonical private directory')
    info = scratch.stat()
    need(info.st_uid == os.geteuid() and not stat.S_IMODE(info.st_mode) & 0o077,
         'Nano import scratch is not private to this controller')
    pidfd = os.pidfd_open(target_guard.pid, 0)
    run = Path(tempfile.mkdtemp(prefix='nano-import-', dir=scratch))
    child = None
    try:
        identity = capture_identity(target_guard.pid)
        target_guard.assert_owned()
        target_guard.assert_fresh()
        need(not select.select([pidfd], [], [], 0)[0], 'Fresh Nano exited before import')
        code = Path(__file__).resolve().parent
        module = __package__
        module_root = Path(__file__).resolve().parents[len(module.split('.'))]
        permit = {'schema': 1, 'phase': 'PARENT_AUTHORIZED_FRESH_TARGET', 'nonce': uuid.uuid4().hex,
                  'identity': identity, 'code_sha256': {name: sha(code / name) for name in CODE_FILES}}
        write_json(run / 'state.json', state)
        write_json(run / 'context.json', target_context)
        write_json(run / 'permit.json', permit)
        begin_import()
        write_json(run / 'parent-authorized.json', {'nonce': permit['nonce'], 'identity': identity})
        env = os.environ.copy()
        for name in ['PYTHONPATH', 'PYTHONHOME', 'LD_PRELOAD', 'LD_AUDIT', 'LD_LIBRARY_PATH', 'GDBINIT']:
            env.pop(name, None)
        env.update(SEMANTIC_NANO_RUN=str(run), SEMANTIC_NANO_CODE_ROOT=str(module_root),
                   SEMANTIC_NANO_MODULE=module, SEMANTIC_NANO_PIDFD=str(pidfd))
        with (run / 'gdb.log').open('xb') as output:
            (run / 'gdb.log').chmod(0o600)
            child = subprocess.Popen(['/usr/bin/gdb', '-nx', '-nh', '-batch', '-iex', 'set auto-load off',
                                      '-iex', 'set debuginfod enabled off', '-x', str(code / 'worker_gdb.py')],
                                     stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                     env=env, pass_fds=(pidfd,), start_new_session=True)
            deadline = time.monotonic() + timeout
            while child.poll() is None:
                need(time.monotonic() < deadline, 'Owned Nano GDB import timed out')
                need(not select.select([pidfd], [], [], 0)[0], 'Owned Nano died during native import')
                if drain is not None:
                    drain()
                time.sleep(.01)
        need(child.returncode == 0 and (run / 'result.json').is_file(),
             'Nano native import failed; inspect its private scratch log')
        result = json.loads((run / 'result.json').read_text())
        need(result['status'] == 'NANO_NATIVE_GRAPH_IMPORTED' and
             result['independent_semantic_readback_required'] is True, 'Nano worker result differs')
        target_guard.assert_owned()
        need(capture_identity(target_guard.pid) == identity, 'Nano identity changed after native import')
        return {**result, 'run_directory': str(run), 'target_activation_authorized': False}
    finally:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=10)
        os.close(pidfd)
