"""Guarded fresh PID/PTY constructor control; no restored source address space."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time
import re

from ..errors import OwnershipError, UnsupportedState
from .lifecycle import run_worker_tree, starting_service, unit_properties


def need(value, message):
    if not value:
        raise OwnershipError(message)


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def stat_pid(pid):
    data = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return {'pid': int(pid), 'ppid': int(data[1]), 'state': data[0],
            'pgid': int(data[2]), 'sid': int(data[3]), 'tty_nr': int(data[4]),
            'tpgid': int(data[5]), 'start_ticks': data[19]}


def namespaces(pid):
    return {key: os.readlink(f'/proc/{pid}/ns/{key}')
            for key in ['pid', 'mnt', 'time', 'net', 'uts', 'ipc']}


def identity(path):
    value = Path(path).stat()
    return {'dev': value.st_dev, 'ino': value.st_ino}


def write_private(path, value):
    temporary = path.with_name(path.name + '.new')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def build_helper(directory, compiler='/usr/bin/gcc'):
    directory = Path(directory)
    need(directory.is_absolute() and directory.resolve(strict=False) == directory, 'Noncanonical helper directory')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    source = Path(__file__).with_name('pid_factory.c')
    header = source.with_name('trace_injection.h')
    tag = hashlib.sha256(source.read_bytes() + header.read_bytes()).hexdigest()[:24]
    output = directory / ('pid-factory-' + tag)
    if not output.exists():
        temporary = directory / ('.build-' + secrets.token_hex(8))
        subprocess.run([compiler, '-O2', '-Wall', '-Wextra', '-march=x86-64', '-mtune=generic',
                        '-o', str(temporary), str(source)], check=True, capture_output=True, timeout=90)
        temporary.chmod(0o700)
        temporary.replace(output)
    return output


class Factory:
    def __init__(self, case):
        self.case = Path(case).resolve(strict=True)
        need((self.case / 'CONSTRUCTOR_OWNER').read_text() == 'semantic-native-constructor-v1\n',
             'Native constructor marker differs')
        self.owner = json.loads((self.case / 'constructor-owner.json').read_text())
        self.assert_owned()

    @classmethod
    def launch_lab(cls, base, binary, *, root_pid, desired_pids, pty_slots, clocks=None, socket_dir=None):
        """Only inside an independently owned, private test/worker namespace."""
        base = Path(base)
        need(base == Path('/work/semantic/native') and base.resolve(strict=True) == base,
             'Lab constructor prefix differs')
        need(os.getuid() == 0 and os.readlink('/proc/1/exe').startswith('/usr/bin/python'),
             'Use the independently isolated Python-PID1 lab; never a host root session')
        desired = set(desired_pids)
        need(root_pid in desired and all(type(pid) is int and pid > 1 for pid in desired), 'Invalid desired PID set')
        need(len(desired) <= 256 and 1 <= pty_slots <= 64, 'Constructor profile bound exceeded')
        pid_limit = int(Path('/proc/sys/kernel/pid_max').read_text())
        need(max(desired) + 8192 < pid_limit, 'Insufficient private namespace PID range')
        case = base / ('case-' + secrets.token_hex(6))
        case.mkdir(mode=0o700)
        (case / 'CONSTRUCTOR_OWNER').write_text('semantic-native-constructor-v1\n')
        (case / 'CONSTRUCTOR_OWNER').chmod(0o600)
        for name in ['root', 'home', 'tmp', 'run', 'var', 'alias']:
            (case / 'fs' / name).mkdir(mode=0o700, parents=True)
        (case / 'fs/tmp').chmod(0o1777)
        socket_dir = Path(socket_dir) if socket_dir is not None else case
        if socket_dir != case:
            need(socket_dir.is_absolute() and socket_dir.is_relative_to('/tmp') and
                 '..' not in socket_dir.parts and socket_dir != Path('/tmp'),
                 'A stable lab socket directory must be below private /tmp')
            (case / 'fs/tmp' / socket_dir.relative_to('/tmp')).mkdir(mode=0o700, parents=True)
        token = secrets.token_hex(32)
        (case / 'control-secret').write_text(token + '\n')
        (case / 'control-secret').chmod(0o600)
        supervisor = case / 'supervisor.py'
        supervisor.write_bytes(Path(__file__).with_name('supervisor.py').read_bytes())
        supervisor.chmod(0o600)
        clocks = clocks or {'monotonic_ns': time.clock_gettime_ns(time.CLOCK_MONOTONIC),
                            'boottime_ns': time.clock_gettime_ns(time.CLOCK_BOOTTIME)}
        binary = Path(binary).resolve(strict=True)
        args = [str(binary), str(case), token, str(clocks['monotonic_ns']), str(clocks['boottime_ns']),
                str(root_pid), str(pty_slots), str(max(desired)), str(supervisor), str(socket_dir), 'lab']
        with (case / 'constructor.stderr').open('wb') as log:
            # PID1 survives its launcher and inherits stdio. A PIPE would keep
            # communicate() waiting for EOF after the launcher already exited.
            launcher = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log,
                                        stderr=log, start_new_session=True)
            need(launcher.wait(timeout=35) == 0, 'Native constructor launch failed; inspect its private log')
        ready = case / 'ready.json'
        deadline = time.monotonic() + 15
        while not ready.is_file():
            need(time.monotonic() < deadline, 'Fresh native constructor did not become ready')
            time.sleep(.02)
        record = json.loads(ready.read_text())
        init = record['outer_init_pid']
        own = {'schema': 'semantic-native-constructor-v1', 'case': str(case), 'phase': 'constructing',
               'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               'caller_namespaces': namespaces('self'), 'caller_root': identity('/'),
               'init_pid': init, 'init_start_ticks': stat_pid(init)['start_ticks'],
               'inner_namespaces': namespaces(init), 'binary_sha256': sha(binary),
               'supervisor_path': str(supervisor), 'supervisor_sha256': sha(supervisor),
               'root_pid': root_pid, 'root_start_ticks_inner': record['root_start_ticks'],
               'socket': str(socket_dir / 'server.sock'), 'desired_pids': sorted(desired),
               'pty_slots': pty_slots, 'source_code_or_registers_imported': False,
               'clock_proof': json.loads((case / 'clock-proof.json').read_text())}
        write_private(case / 'constructor-owner.json', own)
        factory = cls(case)
        factory.request('READY')
        return factory

    @classmethod
    def launch_host(cls, state_root, name, binary, *, root_pid, desired_pids, pty_slots,
                    clocks=None, socket_dir='/tmp/semantic', private_home=True,
                    memory_limit='1G', cpu_quota='100%'):
        """Create only a new explicitly owned instance on an Arch host.

        private_home=True gives independently writable /root and /home. The
        host-root option is reserved for a provider that validates every file
        projection before allowing construction to proceed.
        """
        state_root = Path(state_root)
        need(state_root == Path('/srv/arch-m2m/semantic') and state_root.resolve(strict=True) == state_root,
             'Semantic state root differs')
        need((state_root / 'OWNER').read_text() == 'arch-m2m-semantic-state-v1\n', 'Unowned semantic root')
        need(os.geteuid() == 0 and os.readlink('/proc/1/exe') == '/usr/lib/systemd/systemd',
             'Host construction requires the initial Arch systemd namespace')
        need(re.fullmatch('[a-z][a-z0-9_-]{0,31}', name) is not None, 'Invalid semantic instance name')
        desired = set(desired_pids)
        need(root_pid in desired and all(type(pid) is int and pid > 1 for pid in desired), 'Invalid desired PID set')
        need(len(desired) <= 256 and 1 <= pty_slots <= 64, 'Constructor bound exceeded')
        need(max(desired) + 8192 < int(Path('/proc/sys/kernel/pid_max').read_text()), 'Insufficient PID range')
        unit = 'arch-m2m-semantic-' + name + '.service'
        previous = subprocess.run(['/usr/bin/systemctl', 'show', unit, '-p', 'LoadState', '--value'],
                                  capture_output=True, text=True)
        need(previous.stdout.strip() == 'not-found', 'An instance service with this name already exists')
        case = state_root / 'instances' / name
        case.mkdir(mode=0o700)
        (case / 'CONSTRUCTOR_OWNER').write_text('semantic-native-constructor-v1\n')
        (case / 'CONSTRUCTOR_OWNER').chmod(0o600)
        for directory in ['root', 'home', 'tmp', 'run', 'var', 'alias']:
            (case / 'fs' / directory).mkdir(mode=0o700, parents=True)
        (case / 'fs/tmp').chmod(0o1777)
        socket_dir = Path(socket_dir)
        need(socket_dir.is_absolute() and '..' not in socket_dir.parts, 'Invalid logical socket directory')
        if socket_dir.is_relative_to('/tmp') and socket_dir != Path('/tmp'):
            (case / 'fs/tmp' / socket_dir.relative_to('/tmp')).mkdir(mode=0o700, parents=True)
        else:
            need(socket_dir.parent == Path('/work/cases/integration') and socket_dir.name.startswith('case-'),
                 'Unsupported host socket alias path')
            need(socket_dir.resolve(strict=False) == socket_dir, 'Socket alias contains a symlink')
            socket_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            marker = socket_dir / 'ARCH_M2M_NATIVE_ALIAS_MOUNTPOINT'
            if marker.exists():
                need(marker.read_text() == 'arch-m2m-native-alias-v1\n' and
                     {p.name for p in socket_dir.iterdir()} == {marker.name}, 'Host alias directory is occupied')
            else:
                need(not any(socket_dir.iterdir()), 'Host alias directory is occupied')
                marker.write_text('arch-m2m-native-alias-v1\n')
                marker.chmod(0o600)
        token = secrets.token_hex(32)
        (case / 'control-secret').write_text(token + '\n')
        (case / 'control-secret').chmod(0o600)
        source = Path(__file__).with_name('supervisor.py')
        supervisor = state_root / 'runtime' / ('semantic-supervisor-' + sha(source) + '.py')
        if supervisor.exists():
            need(sha(supervisor) == sha(source), 'Immutable supervisor content differs')
        else:
            descriptor = os.open(supervisor, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(source.read_bytes())
        clocks = clocks or {'monotonic_ns': time.clock_gettime_ns(time.CLOCK_MONOTONIC),
                            'boottime_ns': time.clock_gettime_ns(time.CLOCK_BOOTTIME)}
        binary = Path(binary).resolve(strict=True)
        command = [str(binary), str(case), token, str(clocks['monotonic_ns']), str(clocks['boottime_ns']),
                   str(root_pid), str(pty_slots), str(max(desired)), str(supervisor), str(socket_dir),
                   'host-private' if private_home else 'host']
        arguments = ['--unit=' + unit.removesuffix('.service'), '--collect',
                        '--service-type=exec',
                        '--property=Delegate=yes', '--property=RemainAfterExit=yes', '--property=KillMode=control-group',
                        '--property=TimeoutStopSec=5s', '--property=MemoryMax=' + memory_limit,
                        '--property=CPUQuota=' + cpu_quota, *command]
        with starting_service(case, unit, arguments) as invocation:
            ready = case / 'ready.json'
            deadline = time.monotonic() + 45
            while not ready.is_file():
                status = subprocess.run(['/usr/bin/systemctl', 'show', unit, '-p', 'ActiveState', '--value'],
                                        capture_output=True, text=True)
                need(status.stdout.strip() in ['active', 'activating'], 'Owned constructor failed; inspect its service journal')
                need(time.monotonic() < deadline, 'Owned constructor readiness timed out')
                time.sleep(.05)
            record = json.loads(ready.read_text())
            init = record['outer_init_pid']
            owner = {'schema': 'semantic-native-constructor-v1', 'case': str(case), 'phase': 'constructing',
                     'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                     'caller_namespaces': namespaces('self'), 'caller_root': identity('/'),
                     'init_pid': init, 'init_start_ticks': stat_pid(init)['start_ticks'],
                     'inner_namespaces': namespaces(init), 'binary_sha256': sha(binary),
                     'supervisor_path': str(supervisor), 'supervisor_sha256': sha(supervisor),
                     'root_pid': root_pid, 'root_start_ticks_inner': record['root_start_ticks'],
                     'socket': str(socket_dir / 'server.sock'), 'desired_pids': sorted(desired),
                     'pty_slots': pty_slots, 'source_code_or_registers_imported': False,
                     'clock_proof': json.loads((case / 'clock-proof.json').read_text()),
                     'service_unit': unit, 'service_invocation': invocation, 'private_home': bool(private_home)}
            write_private(case / 'constructor-owner.json', owner)
            factory = cls(case)
            factory.request('READY')
            return factory

    def assert_owned(self):
        owner = self.owner
        need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == owner['boot_id'], 'Constructor belongs to another boot')
        need(namespaces('self') == owner['caller_namespaces'] and identity('/') == owner['caller_root'],
             'Constructor caller namespace/root differs')
        pid = owner['init_pid']
        need(stat_pid(pid)['start_ticks'] == owner['init_start_ticks'] and namespaces(pid) == owner['inner_namespaces'],
             'Constructor PID/namespace identity differs')
        need(owner['inner_namespaces']['pid'] != owner['caller_namespaces']['pid'] and
             owner['inner_namespaces']['mnt'] != owner['caller_namespaces']['mnt'], 'Constructor namespaces are not private')
        expected = owner.get('supervisor_exe_sha256', owner['binary_sha256'])
        need(sha(f'/proc/{pid}/exe') == expected, 'Constructor executable changed unexpectedly')
        if owner['phase'] == 'supervising':
            need(sha(owner['supervisor_path']) == owner['supervisor_sha256'], 'Pinned supervisor source changed')
            need(os.fsencode(owner['supervisor_path']) in Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0'),
                 'Supervisor command differs')

    def request(self, operation, *arguments):
        self.assert_owned()
        token = (self.case / 'control-secret').read_text().strip()
        need(len(token) == 64 and operation in ['READY', 'STATUS', 'ARM', 'AFTER', 'SEAL', 'HANDOFF', 'STOP'],
             'Invalid constructor operation')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(20)
            connection.connect(str(self.case / 'control.sock'))
            connection.sendall((' '.join([token, operation, *map(str, arguments)]) + '\n').encode())
            connection.shutdown(socket.SHUT_WR)
            chunks = bytearray()
            while data := connection.recv(65536):
                chunks.extend(data)
                need(len(chunks) < 1024 * 1024, 'Constructor response exceeds bound')
        result = json.loads(chunks)
        need(result.get('ok') is True or result.get('retry') is True, 'Constructor rejected operation: ' + str(result.get('error')))
        return result

    def run(self, arguments, *, freeze_policy=None, **kwargs):
        self.assert_owned()
        command = ['/usr/bin/nsenter', '--target', str(self.owner['init_pid']), '--mount', '--uts', '--ipc',
                   '--net', '--time', '--pid', '--root', '--wd', '--', *map(str, arguments)]
        return run_worker_tree(self, command, freeze_policy, kwargs)

    def arm(self, parent, child, pty):
        need(child in self.owner['desired_pids'] and child != self.owner['root_pid'], 'Child PID is outside the constructor plan')
        return self.request('ARM', parent, child, pty)

    def after(self):
        deadline = time.monotonic() + 15
        while True:
            response = self.request('AFTER')
            if not response.get('retry'):
                return response
            need(time.monotonic() < deadline, 'Native fork did not complete')
            time.sleep(.01)

    def seal(self):
        return self.request('SEAL')

    def handoff(self):
        self.seal()
        self.request('HANDOFF')
        deadline = time.monotonic() + 10
        ready = self.case / 'handoff-ready.json'
        while not ready.exists():
            need(time.monotonic() < deadline, 'Native supervisor handoff failed')
            time.sleep(.02)
        report = json.loads(ready.read_text())
        need(report['script_sha256'] == self.owner['supervisor_sha256'], 'Handoff script provenance differs')
        self.owner.update(phase='supervising', supervisor_exe_sha256=report['exe_sha256'])
        write_private(self.case / 'constructor-owner.json', self.owner)
        self.assert_owned()
        return report

    def stop(self):
        self.assert_owned()
        if self.owner.get('service_unit'):
            unit = self.owner['service_unit']
            need(unit == 'arch-m2m-semantic-' + self.case.name + '.service', 'Owned service name differs')
            if 'service_invocation' in self.owner:
                need(unit_properties(unit).get('InvocationID') == self.owner['service_invocation'],
                     'Owned service invocation changed')
            subprocess.run(['/usr/bin/systemctl', 'stop', unit], check=True, capture_output=True, timeout=20)
            return
        if self.owner['phase'] == 'supervising':
            pidfd = os.pidfd_open(self.owner['init_pid'])
            try:
                import signal
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            finally:
                os.close(pidfd)
        else:
            self.request('STOP')
