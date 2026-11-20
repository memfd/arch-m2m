"""Explicit owned Nano probe for the semantic laboratory; never a user process.

Run only through the parent's isolated laboratory controller. This helper is
source/test tooling, not an automatic part of a save/restore command.
"""
import argparse
import base64
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time

from .adapter import (ELF_SHA256, NanoError, blob, build_plan, canonical,
                      export_state, load_layout, need, semantic_digest, validate)
from .driver import export_live, import_live
from .boundary import certify


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def process(pid):
    words = Path('/proc/%d/stat' % pid).read_text().rsplit(')', 1)[1].split()
    return {'start_ticks': words[19], 'state': words[0], 'ppid': int(words[1])}


class Guard:
    def __init__(self, record):
        self.record = record
        self.pid = record['pid']
        self.exe_sha256 = ELF_SHA256
        self.boundary_certificate = None
        self.registers = None

    def assert_owned(self):
        need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == self.record['boot_id'], 'Probe boot changed')
        need(os.readlink('/proc/self/ns/pid') == self.record['pid_namespace'], 'Probe namespace changed')
        need(os.readlink('/proc/%d/ns/pid' % self.pid) == self.record['pid_namespace'], 'Target escaped probe namespace')
        current = process(self.pid)
        need(current['start_ticks'] == self.record['start_ticks'], 'Probe target PID was reused')
        need(os.readlink('/proc/%d/cwd' % self.pid) == self.record['cwd'], 'Probe target CWD changed')
        need(sha('/proc/%d/exe' % self.pid) == ELF_SHA256, 'Probe Nano executable changed')
        tasks = list(Path('/proc/%d/task' % self.pid).iterdir())
        need(len(tasks) == 1, 'Probe target is unexpectedly multithreaded')
        group = Path(self.record['cgroup'])
        st = group.stat()
        need([st.st_dev, st.st_ino] == self.record['cgroup_identity'] and
             {int(p) for p in (group / 'cgroup.procs').read_text().split()} == {self.pid},
             'Probe target cgroup membership/identity changed')

    def assert_quiescent(self):
        self.assert_owned()
        need('frozen 1' in (Path(self.record['cgroup']) / 'cgroup.events').read_text(),
             'Owned probe source is not frozen')

    def assert_fresh(self):
        self.assert_owned()
        need(self.record['role'] == 'fresh-target', 'Nano import is restricted to a new target')
        need(not Path(self.record['run'], 'import.started').exists(), 'Nano target import already started')

    def assert_boundary(self, name):
        self.assert_quiescent()
        need(name == 'nano-main-input' and self.boundary_certificate is not None and
             self.boundary_certificate['status'] == 'NANO_MAIN_INPUT_BOUNDARY_VERIFIED',
             'Owned Nano probe has no current main-input stack certificate')


def freeze_own_child(guard):
    """Capture registers without job-control signals, then hand off to freezer."""
    guard.assert_owned()
    need(process(guard.pid)['ppid'] == os.getpid(), 'Boundary probe only traces its own child')
    group = Path(guard.record['cgroup'])
    need('frozen 0' in (group / 'cgroup.events').read_text(), 'Probe child is already frozen')
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long

    class Registers(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in
            'r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs'.split()]

    def trace(request, data=0):
        if libc.ptrace(request, guard.pid, None, data) < 0:
            raise OSError(ctypes.get_errno(), 'Owned Nano boundary ptrace')

    trace(0x4206)
    try:
        trace(0x4207)
        found, status = os.waitpid(guard.pid, 0x40000000)
        need(found == guard.pid and os.WIFSTOPPED(status), 'Nano boundary stop failed')
        values = Registers()
        trace(12, ctypes.byref(values))
        guard.registers = {name: getattr(values, name) for name, _ in Registers._fields_}
        guard.boundary_certificate = None
        (group / 'cgroup.freeze').write_text('1')
    finally:
        trace(17)
    end = time.monotonic() + 5
    while 'frozen 1' not in (group / 'cgroup.events').read_text():
        need(time.monotonic() < end, 'Owned Nano freezer handoff timed out')
        time.sleep(.01)


def certify_own_child(guard):
    guard.assert_quiescent()
    need(guard.registers is not None, 'Probe has no private captured registers')
    executable = os.stat('/proc/%d/exe' % guard.pid)
    bases = []
    for row in Path('/proc/%d/maps' % guard.pid).read_text().splitlines():
        fields = row.split()
        major, minor = (int(value, 16) for value in fields[3].split(':'))
        if (fields[2] == '00000000' and int(fields[4]) == executable.st_ino and
                (major, minor) == (os.major(executable.st_dev), os.minor(executable.st_dev))):
            bases.append(int(fields[0].split('-')[0], 16))
    need(len(bases) == 1, 'Nano boundary image base differs')
    descriptor = os.open('/proc/%d/mem' % guard.pid, os.O_RDONLY | os.O_CLOEXEC)
    try:
        class Memory:
            def read(self, address, size):
                value = os.pread(descriptor, size, address)
                need(len(value) == size, 'Short Nano boundary memory read')
                return value
        return certify(Memory(), bases[0], guard.registers)
    finally:
        os.close(descriptor)


def fingerprint(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOATIME | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        data = stream.read()
        after = os.fstat(stream.fileno())
    need(before == after and stat.S_ISREG(after.st_mode), 'Probe backing file changed')
    fields = {name: getattr(after, name) for name in ['st_dev', 'st_ino', 'st_nlink', 'st_mode', 'st_uid', 'st_gid',
                                                    'st_rdev', 'st_size', 'st_blksize', 'st_blocks']}
    for name in ['st_atim', 'st_mtim', 'st_ctim']:
        value = getattr(after, name + 'e_ns')
        fields[name] = {'tv_sec': value // 1000000000, 'tv_nsec': value % 1000000000}
    return {'filename': blob(b'document.txt'), 'path': blob(b'document.txt'), 'data': blob(data),
            'mode': after.st_mode, 'uid': after.st_uid, 'gid': after.st_gid, 'bytes': after.st_size,
            'mtime_ns': after.st_mtime_ns, 'dev': after.st_dev, 'ino': after.st_ino, 'stat_fields': fields}


def save(path, value):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write('\n')


def snapshot(guard, context):
    guard.boundary_certificate = certify_own_child(guard)
    return export_live(guard, context)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-owned-processes', action='store_true', required=True)
    parser.add_argument('--root', type=Path, default=Path('/work/semantic/nano'))
    parser.add_argument('--with-syntax', action='store_true')
    args = parser.parse_args()
    need(Path('/proc/1/cmdline').read_bytes().split(b'\0')[:2] == [b'/usr/bin/python3', b'/work/tools/lab_init.py'],
         'This probe requires the isolated semantic laboratory PID namespace')
    need(args.root.resolve() == Path('/work/semantic/nano') and sha('/usr/bin/nano') == ELF_SHA256,
         'Probe root or Nano profile differs')
    os.umask(0o077)
    args.root.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='native-roundtrip-', dir=args.root))
    home = folder / 'home'
    home.mkdir(mode=0o700)
    quote_pattern = load_layout()['default_quote_pattern']
    configuration = {'mode': 'ignore', 'files': [], 'startup_verified': True, 'quote_pattern': quote_pattern}
    argv = ['/usr/bin/nano', '--ignorercfiles', '--nowrap', 'document.txt']
    if args.with_syntax:
        rc = folder / 'synthetic.nanorc'
        rc.write_bytes(b'syntax "semantic" "\\.txt$"\ncolor brightred "alpha"\n')
        rc.chmod(0o600)
        configuration = {'mode': 'captured', 'files': [{'logical_path': blob(os.fsencode(rc)), 'data': blob(rc.read_bytes())}],
                         'startup_verified': True, 'quote_pattern': quote_pattern}
        argv = ['/usr/bin/nano', '--rcfile=' + str(rc), '--syntax=semantic', '--nowrap', 'document.txt']
    processes, masters, guards = {}, {}, {}
    cg_line = Path('/proc/1/cgroup').read_text().strip()
    need(cg_line.startswith('0::/'), 'Semantic laboratory must use cgroup v2')
    cg_base = Path('/sys/fs/cgroup') / cg_line[3:].lstrip('/')
    need((cg_line == '0::/' and os.readlink('/proc/self/ns/cgroup') == os.readlink('/proc/1/ns/cgroup')) or
         cg_base.name == 'arch-m2m-semantic-lab.service',
         'Probe must stay under the delegated semantic laboratory cgroup')
    cg_parent = cg_base / ('nano-probe-' + folder.name.removeprefix('native-roundtrip-'))
    cg_parent.mkdir()
    groups = {}
    screen = hashlib.sha256()
    report = {'status': 'RUNNING', 'probe': str(folder), 'synthetic_only': True,
              'source_user_state_accessed': False, 'private_text_printed': False,
              'test_only_relative_CWD_relocation': True, 'syntax': args.with_syntax}

    def drain(role, duration=.15):
        end = time.monotonic() + duration
        while time.monotonic() < end:
            if select.select([masters[role]], [], [], min(.03, max(0, end - time.monotonic())))[0]:
                try:
                    data = os.read(masters[role], 65536)
                except OSError as error:
                    if error.errno == errno.EIO:
                        return
                    raise
                if not data:
                    return
                screen.update(data)

    def stopped(role):
        freeze_own_child(guards[role])

    def thaw(role):
        guards[role].assert_owned()
        group = groups[role]
        (group / 'cgroup.freeze').write_text('0')
        end = time.monotonic() + 5
        while 'frozen 0' not in (group / 'cgroup.events').read_text():
            need(time.monotonic() < end, 'Owned Nano thaw timed out')
            time.sleep(.01)

    def action(role, data):
        thaw(role)
        os.write(masters[role], data)
        drain(role, .25)
        need(processes[role].poll() is None, 'Probe Nano exited during input')
        stopped(role)

    def context(role):
        return {'configuration': configuration, 'backing_file': fingerprint(folder / role / 'document.txt'),
                'locale': 'C.UTF-8', 'speed_encoding': 'numeric_baud'}

    try:
        original = b'alpha one\nbeta two\n'
        timestamp = 1700000000123456789
        exited_ttys = {}
        for role in ['source', 'target']:
            cwd = folder / role
            cwd.mkdir(mode=0o700)
            path = cwd / 'document.txt'
            path.write_bytes(original)
            path.chmod(0o600)
            os.utime(path, ns=(timestamp, timestamp))
            master, slave = os.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 25, 90, 0, 0))

            def setup():
                os.setsid()
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

            env = dict(os.environ, TERM='xterm-256color', LC_ALL='C.UTF-8', HOME=str(home))
            child = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave,
                                     cwd=cwd, env=env, preexec_fn=setup, close_fds=True)
            os.close(slave)
            processes[role], masters[role] = child, master
            drain(role, .5)
            need(child.poll() is None, 'Owned Nano exited at startup')
            group = cg_parent / role
            group.mkdir()
            (group / 'cgroup.procs').write_text(str(child.pid))
            groups[role] = group
            cg_info = group.stat()
            identity = {'pid': child.pid, 'start_ticks': process(child.pid)['start_ticks'],
                        'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                        'pid_namespace': os.readlink('/proc/self/ns/pid'), 'cwd': str(cwd),
                        'role': 'fresh-target' if role == 'target' else 'source', 'run': str(folder),
                        'cgroup': str(group), 'cgroup_identity': [cg_info.st_dev, cg_info.st_ino]}
            guards[role] = Guard(identity)
            stopped(role)
            save(folder / (role + '-owner.json'), identity)
        report['main_boundary'] = certify_own_child(guards['source'])['status']
        action('source', b'\x1bv')
        try:
            certify_own_child(guards['source'])
        except NanoError:
            report['verbatim_boundary_rejected'] = True
        else:
            raise NanoError('Verbatim input continuation was incorrectly admitted as main input')
        action('source', b'v')  # Complete only the owned synthetic verbatim input.
        action('source', 'λ'.encode())
        action('source', b'\x0b')  # Native cut creates both undo and cut-buffer data.
        action('source', b'\x1b:')  # Record a one-character native macro.
        action('source', b'm')
        action('source', b'\x1b:')
        action('source', b'\x01')  # Select a line and create a native indentation undo group.
        action('source', b'\x1e')
        action('source', b'\x1b[B')
        action('source', b'\x1b}')
        action('source', b'\x1e')
        source = snapshot(guards['source'], context('source'))
        need(source['roots']['cutbuffer'] is not None, 'Nonempty cut fixture was not created')
        main = source['objects'][source['roots']['openfile']['ref']]['fields']
        need(main['modified'] == 1 and main['undotop'] is not None, 'Nonempty undo fixture was not created')
        need(source['input']['macro'] and any(node['type'] == 'groupstruct' for node in source['objects'].values()),
             'Recorded macro/indentation group fixture was not created')
        report['recorded_macro_and_indentation_group'] = True
        save(folder / 'source-state.json', source)
        save(folder / 'target-context.json', context('target'))
        thaw('target')
        def begin_import():
            save(folder / 'import.started', {'pid': guards['target'].pid, 'role': 'fresh-target'})

        imported = import_live(source, guards['target'], folder, context('target'), begin_import,
                               drain=lambda: drain('target', .02), timeout=60)
        report['generic_driver'] = imported['status']
        stopped('target')
        restored = snapshot(guards['target'], context('target'))
        save(folder / 'restored-state.json', restored)
        report['initial_semantic_equal'] = canonical(source) == canonical(restored)
        if not report['initial_semantic_equal']:
            def differences(a, b, prefix=''):
                if type(a) != type(b):
                    return [prefix]
                if isinstance(a, dict):
                    return [p for k in sorted(a.keys() | b.keys()) for p in
                            ([prefix + '.' + k] if k not in a or k not in b else differences(a[k], b[k], prefix + '.' + k))]
                if isinstance(a, list):
                    return [prefix + '.length'] if len(a) != len(b) else [p for i, (x, y) in enumerate(zip(a, b)) for p in differences(x, y, prefix + '[' + str(i) + ']')]
                return [] if a == b else [prefix]
            report['differences'] = differences(source, restored)
            raise NanoError('Independent Nano semantic readback differs')
        report['source_digest'] = semantic_digest(source)
        report['actions'] = []
        for name, data in [('undo-indent', b'\x1bu'), ('redo-indent', b'\x1be'),
                           ('play-recorded-macro', b'\x1b;'), ('undo-macro', b'\x1bu'), ('redo-macro', b'\x1be'),
                           ('new-cut', b'\x0b'), ('undo-cut', b'\x1bu'), ('redo-cut', b'\x1be'), ('paste', b'\x15'),
                           ('undo-paste', b'\x1bu'), ('redo-paste', b'\x1be'), ('utf8-edit', 'Ж'.encode())]:
            action('source', data)
            action('target', data)
            a = snapshot(guards['source'], context('source'))
            b = snapshot(guards['target'], context('target'))
            need(canonical(a) == canonical(b), 'Nano behavior differs after ' + name)
            report['actions'].append({'action': name, 'semantic_equal': True})
        for role in ['source', 'target']:
            thaw(role)
            fcntl.ioctl(masters[role], termios.TIOCSWINSZ, struct.pack('HHHH', 31, 101, 0, 0))
        # Wait for both native renderers, rather than racing SIGWINCH with our
        # next freezer capture under a shared CPU quota.
        deadline = time.monotonic() + 10
        layout = load_layout()
        while True:
            ready = []
            for role in ['source', 'target']:
                drain(role, .05)
                guards[role].assert_owned()
                executable = os.stat('/proc/%d/exe' % processes[role].pid)
                base = None
                for line in Path('/proc/%d/maps' % processes[role].pid).read_text().splitlines():
                    values = line.split()
                    major, minor = (int(value, 16) for value in values[3].split(':'))
                    if (values[2] == '00000000' and int(values[4]) == executable.st_ino and
                            (major, minor) == (os.major(executable.st_dev), os.minor(executable.st_dev))):
                        base = int(values[0].split('-')[0], 16)
                need(base is not None, 'Probe Nano mapping disappeared during resize')
                fd = os.open('/proc/%d/mem' % processes[role].pid, os.O_RDONLY | os.O_CLOEXEC)
                try:
                    actual = {name: int.from_bytes(os.pread(fd, layout['variables'][name][0]['size'],
                        base + layout['variables'][name][0]['address']), 'little', signed=True)
                        for name in ['editwinrows', 'editwincols']}
                finally:
                    os.close(fd)
                ready.append(actual == {'editwinrows': 27, 'editwincols': 101})
            if all(ready):
                break
            need(time.monotonic() < deadline, 'Native Nano resize did not settle')
        for role in ['source', 'target']:
            stopped(role)
        resized_source = snapshot(guards['source'], context('source'))
        resized_target = snapshot(guards['target'], context('target'))
        save(folder / 'resized-source.json', resized_source)
        save(folder / 'resized-target.json', resized_target)
        if canonical(resized_source) != canonical(resized_target):
            report['resize_different_globals'] = [name for name in resized_source['globals']
                if resized_source['globals'][name] != resized_target['globals'].get(name)]
            report['resize_different_bootstrap_fields'] = [name for name in resized_source['bootstrap']
                if resized_source['bootstrap'][name] != resized_target['bootstrap'].get(name)]
            report['resize_graph_differs'] = resized_source['objects'] != resized_target['objects']
        need(canonical(resized_source) == canonical(resized_target), 'Nano semantics differ after resize')
        report['resize_semantics_equal'] = True
        for role in ['source', 'target']:
            thaw(role)
            os.write(masters[role], b'\x0f')
            drain(role, .2)
            os.write(masters[role], b'\r')
            drain(role, .35)
            stopped(role)
        source_file = (folder / 'source/document.txt').read_bytes()
        target_file = (folder / 'target/document.txt').read_bytes()
        need(source_file == target_file and target_file != original, 'Native Nano save differs')
        report['saved_bytes_equal'] = True
        report['saved_sha256'] = hashlib.sha256(target_file).hexdigest()
        for role in ['source', 'target']:
            thaw(role)
            os.write(masters[role], b'\x18')
            drain(role, .3)
            need(processes[role].wait(timeout=5) == 0, 'Native Nano failed normal exit')
            original_tty = source['terminal']
            expected = struct.pack('<IIIIB19s', *[original_tty[name] for name in
                ['c_iflag', 'c_oflag', 'c_cflag', 'c_lflag', 'c_line']], bytes(original_tty['c_cc'][:19]))
            actual = fcntl.ioctl(masters[role], 0x5401, bytes(36))
            exited_ttys[role] = actual
            normalized = bytearray(actual)
            reference = bytearray(expected)
            baud_mask = 0x100f | (0x100f << 16)
            for raw in [normalized, reference]:
                flags = struct.unpack_from('<I', raw, 8)[0]
                struct.pack_into('<I', raw, 8, flags & ~baud_mask)
            need(normalized == reference, 'Native Nano changed pre-editor flags/control characters')
            speed_codes = dict(enumerate([0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800,
                                         2400, 4800, 9600, 19200, 38400]))
            speed_codes.update({4097 + index: speed for index, speed in enumerate([
                57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000,
                1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000])})
            cflag = struct.unpack_from('<I', actual, 8)[0]
            output_code, input_code = cflag & 0x100f, (cflag >> 16) & 0x100f
            need(speed_codes[output_code] == original_tty['c_ospeed'] and
                 speed_codes[input_code or output_code] == original_tty['c_ispeed'],
                 'Native Nano baud rates differ from pre-editor state')
        need(exited_ttys['source'] == exited_ttys['target'], 'Migrated Nano exit TTY differs from unmigrated source oracle')
        report['normal_exit'] = True
        report['tty_exit_matches_unmigrated_source'] = True
        report['tty_exit_nonbaud_controls_and_numeric_baud_match_original'] = True
        report['status'] = 'NANO_SEMANTIC_NATIVE_ROUNDTRIP_PASS'
    except BaseException as error:
        report.update(status='FAIL', error_type=type(error).__name__, error=str(error))
    finally:
        for role, child in processes.items():
            if child.poll() is None:
                guards[role].assert_owned()
                child.kill()
                child.wait(timeout=5)
        for master in masters.values():
            os.close(master)
        for group in groups.values():
            need(not (group / 'cgroup.procs').read_text().strip(), 'Owned Nano cleanup left an application task')
            group.rmdir()
        cg_parent.rmdir()
        report['signal_stop_continue_used'] = False
        report['screen_sha256'] = screen.hexdigest()
        save(folder / 'result.json', report)
    print(json.dumps(report))
    return 0 if report['status'] == 'NANO_SEMANTIC_NATIVE_ROUNDTRIP_PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
