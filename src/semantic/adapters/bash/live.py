# SPDX-License-Identifier: MIT
"""Owned live wrappers around semantic export and fresh-target activation."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

from .adapter import export_state, need
from .compiler import write_target_plan
from .encoding import decoded
from .profile import ELFS
from .validate import validate_state


def module_bases(pid):
    result = {}
    lines = Path(f'/proc/{pid}/maps').read_text().splitlines()
    for module, spec in ELFS.items():
        path = Path(spec['path'])
        with path.open('rb') as stream:
            need(hashlib.file_digest(stream, 'sha256').hexdigest() == spec['sha256'], 'Installed Bash adapter ELF differs')
        inode = path.stat()
        matches = []
        for line in lines:
            row = line.split(maxsplit=5)
            if len(row) == 6 and row[5] == str(path) and row[2] == '00000000':
                major, minor = [int(value, 16) for value in row[3].split(':')]
                need(int(row[4]) == inode.st_ino and (major, minor) == (os.major(inode.st_dev), os.minor(inode.st_dev)),
                     'Loaded Bash/Readline inode differs from verified ELF')
                matches.append(int(row[0].split('-')[0], 16))
        need(len(matches) == 1, 'Native module mapping absent/ambiguous')
        result[module] = matches[0]
    return result


def export_live(pid, guard, *, logical_id, context):
    from ... import memory as memory_module
    need(guard.pid == pid and guard.exe_sha256 == ELFS['bash']['sha256'], 'Source guard differs from Bash profile')
    guard.assert_owned()
    guard.assert_quiescent()
    with memory_module.ProcMemory(pid, guard) as memory:
        result = export_state(memory, logical_id, module_bases(pid), context=context)
    guard.assert_owned()
    guard.assert_quiescent()
    return result


def construction_environment(state):
    """Minimum native constructor locale/terminal; do not evaluate saved strings."""
    validate_state(state)
    objects = state['process']['objects']
    reference = state['process']['readline']['strings']['rl_terminal_name']
    need(reference is not None, 'Native terminal name is required')
    obj = objects[reference]
    terminal = decoded(obj['storage'])[:obj['cstring_length']]
    need(terminal and all(c in b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.+-' for c in terminal),
         'Unsupported native terminal name')
    return {'LANG': state['startup_locale'], 'TERM': terminal.decode('ascii')}


def construction_signals(state):
    """Inherited SIG_IGN set, distinct from reversible user-configured traps.

    The exact native signal_is_hard_ignored implementation masks bit0x2.
    Set these ignores before exec of the fresh Bash; reset other inherited
    dispositions to defaults and let Bash initialize its own native handlers.
    """
    import struct
    validate_state(state)
    raw = decoded(state['integer_arrays']['sigmodes'])
    modes = struct.unpack('<%dI' % (len(raw) // 4), raw)
    return [number for number in range(1, min(len(modes), 65)) if modes[number] & 2]


def nano_launch_line(state, argv):
    """Quote only a separately verified Nano argv; never parse/replay history."""
    validate_state(state)
    need(state['mode'] == 'foreground-child' and isinstance(argv, list) and 1 <= len(argv) <= 64,
         'Foreground Nano argv is required')
    need(all(isinstance(value, bytes) and value and b'\0' not in value and len(value) <= 1048576 for value in argv),
         'Invalid foreground argv bytes')
    need(argv[0] in [b'nano', b'/usr/bin/nano'], 'Initial child adapter supports the pinned Nano command only')
    objects = state['process']['objects']
    def text(reference):
        obj = objects[reference]
        return decoded(obj['storage'])[:obj['cstring_length']]
    for obj in objects.values():
        if obj['kind'] == 'shell_variable' and obj['fields']['attributes'] & 8:
            need(text(obj['fields']['name']) != argv[0], 'Saved function shadows the requested Nano command')
    # Every word is quoted, so saved aliases and shell metacharacters cannot be
    # evaluated. The temporary native command hash pins a short argv0 to /usr/bin.
    return b' '.join(b"'" + value.replace(b"'", b"'\\''") + b"'" for value in argv) + b'\n'


def child_environment_vector(state, supplied=None):
    """Build a literal execve environment without evaluating shell variables."""
    validate_state(state)
    if isinstance(supplied, list):
        values = list(supplied)
    else:
        need(supplied is None or isinstance(supplied, dict), 'Child environment must be byte rows or approved overrides')
        reference = state['extension']['environment_roots']['export_env']
        need(reference is not None and state['persistent_scalars']['array_needs_making'] == 0,
             'Parent environment cache is stale; provide the actual Nano startup environment')
        objects = state['process']['objects'];values = []
        for item in objects[reference]['items']:
            obj = objects[item];values.append(decoded(obj['storage'])[:obj['cstring_length']])
        if supplied:
            need(set(supplied) <= {'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM'}, 'Unapproved child environment override')
            names = {name.encode() for name in supplied}
            values = [value for value in values if value.split(b'=', 1)[0] not in names]
            for name, value in supplied.items():
                need(isinstance(value, (bytes, str)), 'Invalid child locale/terminal value')
                values.append(name.encode() + b'=' + (value.encode() if isinstance(value, str) else value))
    need(len(values) <= 65536 and all(isinstance(value, bytes) and b'=' in value and b'\0' not in value
                                    and len(value) <= 1048576 for value in values), 'Invalid child environment rows')
    need(sum(map(len, values)) <= 64 * 1024 * 1024, 'Child environment exceeds bound')
    for value in values:
        name = value.split(b'=', 1)[0]
        need(name and not name.startswith(b'LD_') and name not in [b'GLIBC_TUNABLES', b'GCONV_PATH', b'LOCPATH', b'TERMINFO', b'TERMINFO_DIRS'],
             'Child loader/locale/terminfo override is outside the supported profile')
    return values


def import_live(state, target_guard, scratch, *, begin_import,
                complete_import=None, kernel_context=None, child_argv=None,
                child_environment=None, cc='cc', gdb='gdb', helper=None):
    """Hydrate one fresh native Bash. A failed target must be discarded.

    guard requires pid, exe_sha256, assert_owned(), assert_fresh(). The caller
    must run inside the target PID/mount namespace, keep its PTY private, and
    durably consume its fresh-target token in begin_import(). This function
    never freezes a source or runs a command from its history/function bodies.
    """
    validate_state(state)
    if state['mode'] == 'foreground-child':
        nano_launch_line(state, child_argv)
        child_environment = child_environment_vector(state, child_environment)
    target_guard.assert_owned()
    target_guard.assert_fresh()
    pid = target_guard.pid
    need(target_guard.exe_sha256 == ELFS['bash']['sha256'], 'Target Bash profile differs')
    module_bases(pid)
    proc = Path(f'/proc/{pid}')
    need(os.readlink(proc / 'ns/pid') == os.readlink('/proc/self/ns/pid') and
         os.readlink(proc / 'ns/mnt') == os.readlink('/proc/self/ns/mnt'),
         'Importer must run in the target PID/mount namespace')
    scratch = Path(scratch)
    need(scratch.is_absolute() and scratch.resolve(strict=False) == scratch,
         'Target scratch path must be absolute without symlinks')
    write_target_plan(state, scratch)
    helper_path = scratch / 'heap_import.so'
    if helper is None:
        subprocess.run([cc, '-shared', '-fPIC', '-O2', '-march=x86-64', '-mtune=generic',
                        '-o', str(helper_path), str(Path(__file__).with_name('heap_loader.c'))],
                       stdin=subprocess.DEVNULL, check=True, capture_output=True, timeout=60)
    else:
        helper_path.write_bytes(Path(helper).read_bytes())
    helper_path.chmod(0o700)
    stat_fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
    identity = {'pid': pid, 'start_ticks': stat_fields[19], 'supervisor': int(stat_fields[1]),
                'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                'pid_namespace': os.readlink(proc / 'ns/pid'),
                'mount_namespace': os.readlink(proc / 'ns/mnt'), 'fresh_target': True}
    request = {'target': identity, 'scratch': str(scratch), 'helper': str(helper_path),
               'helper_sha256': hashlib.sha256(helper_path.read_bytes()).hexdigest(),
               'python_root': str(Path(__file__).resolve().parents[3]), 'kernel_context': kernel_context}
    if child_argv is not None:
        from .encoding import encoded
        request['child_argv'] = [encoded(value) for value in child_argv]
        request['child_environment'] = [encoded(value) for value in child_environment]
    request_path = scratch / 'request.json'
    request_path.write_text(json.dumps(request, sort_keys=True) + '\n')
    request_path.chmod(0o600)
    target_guard.assert_owned()
    target_guard.assert_fresh()
    begin_import()
    environment = dict(os.environ, BASH_SEMANTIC_REQUEST=str(request_path), DEBUGINFOD_URLS='')
    with (scratch / 'gdb.private.log').open('wb') as output:
        result = subprocess.run([gdb, '-nx', '-nh', '-batch', '-ex', 'set auto-load off',
                                 '-ex', 'set debuginfod enabled off', '-x',
                                 str(Path(__file__).with_name('import_worker.gdb.py'))],
                                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                env=environment, timeout=180)
    (scratch / 'gdb.private.log').chmod(0o600)
    target_guard.assert_owned()
    need(result.returncode == 0 and (scratch / 'import-report.json').is_file(),
         'Bash target hydration failed; discard only this fresh target and inspect its private log')
    report = json.loads((scratch / 'import-report.json').read_text())
    need(report['helper_unmapped'] is True and report['source_commands_executed'] is False,
         'Bash import cleanup/data-only proof is missing')
    if complete_import is not None:
        complete_import(report)
    return report


def finalize_child(state, target_guard, prepared, child_guard, scratch, *, begin_finalize,
                   complete_finalize=None, preserve_virtual_ids=True, gdb='gdb'):
    """Finalize around a real native Nano child without replacing its wait stack."""
    validate_state(state)
    need(state['mode'] == 'foreground-child', 'No foreground child state to finalize')
    target_guard.assert_owned();child_guard.assert_owned()
    need(target_guard.exe_sha256 == ELFS['bash']['sha256'], 'Foreground parent ABI differs')
    need(child_guard.exe_sha256 == '6e4c1da52005cc20b4d2514382e7a5d416ec0fe3afc9d8d212de0454b12e6e0c',
         'Foreground child is not the pinned Nano binary')
    if preserve_virtual_ids:
        need(child_guard.pid == state['foreground_job']['child_pid'],
             'Constructor did not preserve the source virtual child PID')
    prepared = Path(prepared);scratch = Path(scratch)
    need(prepared.is_absolute() and prepared.resolve(strict=True) == prepared and
         scratch.is_absolute() and scratch.resolve(strict=False) == scratch, 'Invalid target scratch path')
    receipt = json.loads((prepared / 'import-report.json').read_text())
    need(receipt['status'] == 'BASH_STATE_PREPARED_FOR_CHILD', 'Parent was not prepared for a native child')
    need(json.loads((prepared / 'state.json').read_text()) == state, 'Prepared parent state differs')
    scratch.mkdir(mode=0o700)
    def identity(guard):
        path = Path(f'/proc/{guard.pid}')
        fields = (path / 'stat').read_text().rsplit(')', 1)[1].split()
        return {'pid': guard.pid, 'start_ticks': fields[19], 'supervisor': int(fields[1]),
                'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                'pid_namespace': os.readlink(path / 'ns/pid'),
                'mount_namespace': os.readlink(path / 'ns/mnt'), 'exe_sha256': guard.exe_sha256}
    request = {'target': identity(target_guard), 'child': identity(child_guard),
               'prepared': str(prepared), 'python_root': str(Path(__file__).resolve().parents[3])}
    request_path = scratch / 'request.json'
    request_path.write_text(json.dumps(request, sort_keys=True) + '\n');request_path.chmod(0o600)
    target_guard.assert_owned();child_guard.assert_owned();begin_finalize()
    environment = dict(os.environ, BASH_SEMANTIC_FINALIZE=str(request_path), DEBUGINFOD_URLS='')
    with (scratch / 'gdb.private.log').open('wb') as output:
        result = subprocess.run([gdb, '-nx', '-nh', '-batch', '-ex', 'set auto-load off',
                                 '-ex', 'set debuginfod enabled off', '-x',
                                 str(Path(__file__).with_name('finalize_child.gdb.py'))],
                                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                env=environment, timeout=180)
    (scratch / 'gdb.private.log').chmod(0o600)
    target_guard.assert_owned();child_guard.assert_owned()
    need(result.returncode == 0 and (scratch / 'finalize-report.json').is_file(),
         'Foreground parent finalize failed; discard only this fresh target')
    report = json.loads((scratch / 'finalize-report.json').read_text())
    if complete_finalize is not None:complete_finalize(report)
    return report
