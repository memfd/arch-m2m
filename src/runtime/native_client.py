#!/usr/bin/python3
"""Owned stock-Arch tmux CLI/terminal client; run from the initial host as root.

Examples:
  python3 -I native_client.py --owner /srv/arch-m2m/native/instances/NAME/owner.json check
  python3 -I native_client.py --owner OWNER cli -- list-sessions
  python3 -I native_client.py --owner OWNER attach --session work

The client enters init's private mount/PID namespaces and the tmux server's
(possibly different) time namespace. Its root is the verified current host '/'.
Attach allocates its PTY only after entry. Every input byte, including Ctrl-],
is forwarded; detach with the saved tmux prefix and detach binding as usual.
No server/window policy is changed. --ignore-size is an optional native client
flag. Closing this bridge terminates only the newly created client, never the
server or restored process tree. Terminal contents are not logged.
"""
import argparse
import collections
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import sys
import tempfile
import termios
import time
import tty

BASE = Path('/srv/arch-m2m/native')
RUNTIME = BASE / 'runtime'
SCHEMA = 'arch-m2m-host-runtime-v1'
MAX_QUEUE = 256 * 1024


class GuardError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise GuardError(message)


def process_stat(pid):
    raw = Path('/proc/%d/stat' % pid).read_text()
    tail = raw.rsplit(')', 1)[1].split()
    return {'pid': int(raw.split(' ', 1)[0]), 'state': tail[0],
            'ppid': int(tail[1]), 'start_ticks': tail[19]}


def status_fields(pid):
    return dict(line.split(':', 1) for line in Path('/proc/%d/status' % pid).read_text().splitlines() if ':' in line)


def identity(path):
    info = os.stat(path)
    return {'dev': info.st_dev, 'ino': info.st_ino}


def hash_fd(fd):
    position = os.lseek(fd, 0, os.SEEK_CUR)
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        with os.fdopen(os.dup(fd), 'rb') as stream:
            return hashlib.file_digest(stream, 'sha256').hexdigest()
    finally:
        os.lseek(fd, position, os.SEEK_SET)


def open_regular(path, *, trusted=False):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode), 'Expected a regular control file')
        if trusted:
            require(info.st_uid == 0 and not info.st_mode & 0o022,
                    'Control file must be root-owned and not group/world writable')
        return fd
    except BaseException:
        os.close(fd)
        raise


def validate_shape(owner):
    require(isinstance(owner, dict), 'Owner metadata must be a JSON object')
    required = ['init_host_pid', 'server_host_pid', 'boot_id',
                'init_start_ticks_host', 'server_start_ticks_host',
                'pid_namespace', 'mount_namespace', 'supervisor_exe_sha256',
                'supervisor_script_path', 'supervisor_script_sha256',
                'socket_logical', 'tmux_exe_sha256', 'host_root_identity',
                'app_cgroup_host_path', 'app_cgroup_identity']
    require(all(name in owner for name in required), 'Owner metadata is incomplete')
    require(owner.get('schema') == SCHEMA, 'Owner schema is not the native Arch runtime schema')
    for name in ['init_host_pid', 'server_host_pid']:
        require(type(owner[name]) is int and owner[name] > 1, 'Invalid host PID')
    require(owner['init_host_pid'] != owner['server_host_pid'], 'Supervisor and server must be separate processes')
    for name in ['init_start_ticks_host', 'server_start_ticks_host']:
        require(str(owner[name]).isdigit(), 'Invalid process start ticks')
    for name in ['supervisor_exe_sha256', 'supervisor_script_sha256', 'tmux_exe_sha256']:
        require(isinstance(owner[name], str) and re.fullmatch('[0-9a-f]{64}', owner[name]), 'Invalid executable/script fingerprint')
    for name, kind in [('pid_namespace', 'pid'), ('mount_namespace', 'mnt')]:
        require(isinstance(owner[name], str) and re.fullmatch(kind + r':\[[0-9]+\]', owner[name]), 'Invalid namespace identity')
    require(isinstance(owner['supervisor_script_path'], str) and isinstance(owner['app_cgroup_host_path'], str), 'Invalid runtime control path')
    script = Path(owner['supervisor_script_path'])
    require(script.is_absolute() and script.is_relative_to(RUNTIME) and '..' not in script.parts,
            'Supervisor script is outside the owned runtime directory')
    logical = owner['socket_logical']
    require(isinstance(logical, str) and logical.startswith('/') and '\0' not in logical
            and not any(ord(char) < 32 or ord(char) == 127 for char in logical), 'Invalid logical socket path')
    for name in ['host_root_identity', 'app_cgroup_identity']:
        require(isinstance(owner[name], dict) and set(owner[name]) == {'dev', 'ino'}
                and all(type(owner[name][key]) is int for key in ['dev', 'ino']), 'Invalid root/cgroup identity')


def acquire_operation_lock(owner, owner_path):
    """Optional cooperative lock shared with the host save/restore controller."""
    if not owner.get('operation_lock'):
        return None
    instance = Path(owner['instance']).resolve(strict=True)
    require(instance.parent == BASE / 'instances' and Path(owner_path).resolve(strict=True).parent == instance,
            'Operation lock instance differs from owner metadata')
    lock = Path(owner['operation_lock'])
    require(lock == instance / 'runtime.lock', 'Unexpected instance operation lock path')
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
                'Operation lock must be a private root-owned regular file')
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise GuardError('Instance save/restore operation is in progress; no client started') from error
        return fd
    except BaseException:
        os.close(fd)
        raise


class PinnedRuntime:
    """Open namespace/pid/executable descriptors prevent PID/path replacement races."""
    def __init__(self, owner_path):
        self.fds = []
        self.owner = None
        try:
            require(os.geteuid() == 0, 'Run from the host as root')
            require(os.readlink('/proc/self/ns/pid') == os.readlink('/proc/1/ns/pid')
                    and os.readlink('/proc/self/ns/time') == os.readlink('/proc/1/ns/time'),
                    'Start this tool in the initial host PID/time view')
            require(len(list(Path('/proc/self/task').iterdir())) == 1, 'Namespace entry needs a single-threaded client')
            fd = self.keep(open_regular(owner_path, trusted=True))
            require(os.fstat(fd).st_size <= 4 * 1024 * 1024, 'Owner metadata is too large')
            with os.fdopen(os.dup(fd), 'rb') as stream:
                owner = json.load(stream)
            validate_shape(owner)
            self.owner = owner
            lockfd = acquire_operation_lock(owner, owner_path)
            if lockfd is not None:
                self.keep(lockfd)  # Parent relay retains SH until the client exits.
            require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == owner['boot_id'], 'Owner belongs to a different boot')
            require(owner['pid_namespace'] != os.readlink('/proc/self/ns/pid')
                    and owner['mount_namespace'] != os.readlink('/proc/self/ns/mnt'), 'Runtime namespaces are not private')
            require(identity('/') == owner['host_root_identity'], 'Current host root differs from owner metadata')
            self.init_pidfd = self.keep(os.pidfd_open(owner['init_host_pid'], 0))
            self.server_pidfd = self.keep(os.pidfd_open(owner['server_host_pid'], 0))
            self._check_processes()
            script_fd = self.keep(open_regular(owner['supervisor_script_path'], trusted=True))
            require(hash_fd(script_fd) == owner['supervisor_script_sha256'], 'Supervisor script fingerprint differs')
            argv = Path('/proc/%d/cmdline' % owner['init_host_pid']).read_bytes().split(b'\0')
            require(os.fsencode(owner['supervisor_script_path']) in argv, 'Supervisor command does not name the pinned script')
            self.rootfd = self.keep(os.open('/proc/%d/root' % owner['init_host_pid'], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC))
            self.ns = {}
            for name, pid in [('mnt', owner['init_host_pid']), ('pid', owner['init_host_pid']), ('time', owner['server_host_pid'])]:
                self.ns[name] = self.keep(os.open('/proc/%d/ns/%s' % (pid, name), os.O_RDONLY | os.O_CLOEXEC))
            self.server_time_namespace = os.readlink('/proc/%d/ns/time' % owner['server_host_pid'])
            if owner.get('app_time_namespace'):
                require(self.server_time_namespace == owner['app_time_namespace'], 'Server time namespace differs')
            self.pts_identity = identity('/proc/%d/root/dev/pts' % owner['init_host_pid'])
            require(self.pts_identity != identity('/dev/pts'), 'Runtime devpts is not private')
            self.execfd = self.keep(os.open('/proc/%d/root/usr/bin/tmux' % owner['init_host_pid'], os.O_RDONLY | os.O_CLOEXEC))
            require(stat.S_ISREG(os.fstat(self.execfd).st_mode) and hash_fd(self.execfd) == owner['tmux_exe_sha256'],
                    'Namespace /usr/bin/tmux does not match the running stock server')
            server_status = status_fields(owner['server_host_pid'])
            self.server_inner_pid = int(server_status['NSpid'].split()[-1])
            if owner.get('server_inner_pid') is not None:
                require(self.server_inner_pid == owner['server_inner_pid'], 'Server namespace PID differs')
            self.server_uid = int(server_status['Uid'].split()[1])
            self.server_gid = int(server_status['Gid'].split()[1])
            self._check_processes()
            self.alive()
        except BaseException:
            self.close()
            raise

    def keep(self, fd):
        self.fds.append(fd)
        return fd

    def _check_processes(self):
        owner = self.owner
        for role, pid, tick, expected_hash in [
                ('Supervisor', owner['init_host_pid'], owner['init_start_ticks_host'], owner['supervisor_exe_sha256']),
                ('Server', owner['server_host_pid'], owner['server_start_ticks_host'], owner['tmux_exe_sha256'])]:
            before = process_stat(pid)
            require(before['start_ticks'] == str(tick) and before['state'] not in ['T', 't', 'Z', 'X', 'x'], role + ' identity/state differs')
            require(status_fields(pid)['TracerPid'].strip() == '0', role + ' has an active tracer')
            for name, key in [('pid', 'pid_namespace'), ('mnt', 'mount_namespace')]:
                require(os.readlink('/proc/%d/ns/%s' % (pid, name)) == owner[key], role + ' namespace differs')
            require(os.readlink('/proc/%d/root' % pid) == '/' and identity('/proc/%d/root' % pid) == owner['host_root_identity'],
                    role + ' is not using the current host root')
            with open('/proc/%d/exe' % pid, 'rb') as stream:
                require(hashlib.file_digest(stream, 'sha256').hexdigest() == expected_hash, role + ' executable fingerprint differs')
            require(process_stat(pid)['start_ticks'] == before['start_ticks'], role + ' changed during validation')
        group = Path(owner['app_cgroup_host_path'])
        require(group.is_absolute() and group.is_relative_to('/sys/fs/cgroup') and '..' not in group.parts,
                'Invalid application cgroup path')
        require(identity(group) == owner['app_cgroup_identity'], 'Application cgroup identity differs')
        require(owner['server_host_pid'] in {int(value) for value in (group / 'cgroup.procs').read_text().split()},
                'Server is outside the owned application cgroup')

    def alive(self):
        require(not select.select([self.init_pidfd, self.server_pidfd], [], [], 0)[0], 'Owned runtime has exited')

    def enter(self):
        # All start ticks above were checked in host time/PID view. Do not compare
        # them again after changing time namespace; pidfds remain authoritative.
        self._check_processes()
        self.alive()
        group = Path(self.owner['app_cgroup_host_path'])
        events = dict(line.split() for line in (group / 'cgroup.events').read_text().splitlines())
        require(events.get('frozen') == '0', 'Applications are frozen for an owned checkpoint/restore operation')
        libc = ctypes.CDLL(None, use_errno=True)
        libc.setns.argtypes = [ctypes.c_int, ctypes.c_int]
        libc.setns.restype = ctypes.c_int
        for name in ['mnt', 'time', 'pid']:
            if libc.setns(self.ns[name], 0):
                error = ctypes.get_errno()
                raise OSError(error, 'Unable to enter pinned ' + name + ' namespace')
        # Re-anchor to init's mount-tree view of the SAME verified host '/'.
        # This is not a source/guest rootfs or an alternate filesystem image.
        os.fchdir(self.rootfd)
        os.chroot('.')
        os.chdir('/')
        require(identity('/') == self.owner['host_root_identity'], 'Entered root identity differs')
        require(identity('/dev/pts') == self.pts_identity, 'Entered devpts identity differs')
        self.alive()
        verify_socket_peer(self.owner['socket_logical'], self.owner['server_host_pid'], self.server_uid, self.server_gid)
        self.alive()

    def child_check(self):
        require(os.readlink('/proc/self/ns/pid') == self.owner['pid_namespace'], 'Client did not enter private PID namespace')
        require(os.readlink('/proc/self/ns/mnt') == self.owner['mount_namespace'], 'Client did not enter private mount namespace')
        require(os.readlink('/proc/self/ns/time') == self.server_time_namespace, 'Client did not enter server time namespace')
        require(identity('/dev/pts') == self.pts_identity, 'Client has a different devpts')
        self.alive()

    def close(self, except_fd=None):
        for fd in self.fds:
            if fd != except_fd:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self.fds = [except_fd] if except_fd in self.fds else []


def verify_socket_peer(path, pid, uid, gid):
    """No tmux command is sent; verify the actual listener, including symlink aliases."""
    require(stat.S_ISSOCK(os.stat(path).st_mode), 'Owned tmux socket is absent')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(3)
        probe.connect(path)
        peer = struct.unpack('3i', probe.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
        require(peer == (pid, uid, gid), 'Socket peer is not the pinned tmux server')


def validated_size(raw=None, rows=None, cols=None):
    require((rows is None) == (cols is None), '--rows and --cols must be supplied together')
    if rows is not None:
        require(type(rows) is int and type(cols) is int and 2 <= rows <= 10000 and 2 <= cols <= 10000, 'Terminal dimensions must be integers between 2 and 10000')
        return struct.pack('HHHH', rows, cols, 0, 0)
    require(raw is not None and len(raw) == 8, 'A terminal size is required')
    height, width, _, _ = struct.unpack('HHHH', raw)
    require(2 <= height <= 10000 and 2 <= width <= 10000, 'Unknown terminal size; provide --rows and --cols')
    return raw


def winsize(fd):
    return fcntl.ioctl(fd, termios.TIOCGWINSZ, bytes(8))


def open_private_pty(expected_pts, size):
    require(identity('/dev/pts') == expected_pts, 'Private devpts changed before PTY allocation')
    master = os.open('/dev/pts/ptmx', os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    slave = None
    try:
        require(os.fstat(master).st_dev == expected_pts['dev'], 'PTY master was allocated outside private devpts')
        libc = ctypes.CDLL(None, use_errno=True)
        for name in ['grantpt', 'unlockpt']:
            function = getattr(libc, name)
            function.argtypes = [ctypes.c_int]
            function.restype = ctypes.c_int
            if function(master):
                raise OSError(ctypes.get_errno(), 'Private PTY initialization failed')
        libc.ptsname_r.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t]
        libc.ptsname_r.restype = ctypes.c_int
        buffer = ctypes.create_string_buffer(4096)
        error = libc.ptsname_r(master, buffer, len(buffer))
        if error:
            raise OSError(error, 'Private PTY slave lookup failed')
        name = os.fsdecode(buffer.value)
        require(re.fullmatch(r'/dev/pts/[0-9]+', name), 'Unexpected private PTY name')
        slave = os.open(name, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        require(os.fstat(slave).st_dev == expected_pts['dev'], 'PTY slave is outside private devpts')
        fcntl.ioctl(slave, termios.TIOCSWINSZ, size)
        tty.setraw(slave)
        return master, slave
    except BaseException:
        os.close(master)
        if slave is not None:
            os.close(slave)
        raise


def client_environment(term=None):
    result = os.environ.copy()
    for key in ['TMUX', 'TMUX_PANE', 'LD_PRELOAD', 'LD_AUDIT', 'LD_LIBRARY_PATH', 'LD_DEBUG', 'LD_PROFILE', 'GLIBC_TUNABLES']:
        result.pop(key, None)
    result['PATH'] = '/usr/bin:/bin'
    if term:
        require(re.fullmatch(r'[A-Za-z0-9_.+\-]+', term), 'Invalid TERM name')
        result['TERM'] = term
    return result


def client_arguments(owner, command, *, session=None, readonly=False, ignore_size=False):
    # -N forbids starting an unmanaged replacement server if this one exits.
    argv = ['/usr/bin/tmux', '-N', '-u', '-S', owner['socket_logical'], '--']
    if command is None:
        argv.extend(['attach-session', '-E'])
        if readonly:
            argv.append('-r')
        if ignore_size:
            argv.extend(['-f', 'ignore-size'])
        if session is not None:
            require('\0' not in session, 'Invalid session target')
            argv.extend(['-t', session])
    else:
        require(command and not command[0].startswith('-') and all('\0' not in part for part in command),
                'CLI requires a tmux command after --; global socket overrides are not accepted')
        argv.extend(command)
    return argv


def reset_child_signals():
    for number in [signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP,
                   signal.SIGPIPE, signal.SIGCHLD, signal.SIGWINCH, signal.SIGTSTP, signal.SIGCONT]:
        signal.signal(number, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_SETMASK, [])


def send_client_signal(pidfd, number):
    try:
        signal.pidfd_send_signal(pidfd, number)
    except ProcessLookupError:
        pass


def reap_client(pid):
    try:
        found, status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED | os.WCONTINUED)
    except ChildProcessError:
        return ('exited', 0)
    if not found:
        return None
    if os.WIFSTOPPED(status):
        return ('stopped', os.WSTOPSIG(status))
    if os.WIFCONTINUED(status):
        return ('continued', 0)
    code = os.waitstatus_to_exitcode(status)
    return ('exited', code if code >= 0 else 128 - code)


class Signals:
    def __enter__(self):
        self.queue = collections.deque()
        self.readfd, self.writefd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.previous = {}
        self.wakeup = signal.set_wakeup_fd(self.writefd)
        for number in [signal.SIGCHLD, signal.SIGWINCH, signal.SIGINT, signal.SIGQUIT,
                       signal.SIGHUP, signal.SIGTERM, signal.SIGTSTP, signal.SIGCONT]:
            self.previous[number] = signal.getsignal(number)
            signal.signal(number, self.handler)
        return self

    def handler(self, number, frame):
        self.queue.append(number)

    def drain(self):
        while True:
            try:
                if not os.read(self.readfd, 4096):
                    break
            except BlockingIOError:
                break
        queued = list(self.queue)
        self.queue.clear()
        return queued

    def __exit__(self, *unused):
        signal.set_wakeup_fd(self.wakeup)
        for number, previous in self.previous.items():
            signal.signal(number, previous)
        os.close(self.readfd)
        os.close(self.writefd)


def wait_cli(pid, pidfd, runtime):
    code = None
    deadline = None
    with Signals() as events:
        while code is None:
            ready = select.select([pidfd, events.readfd, runtime.init_pidfd, runtime.server_pidfd], [], [], .25)[0]
            if runtime.init_pidfd in ready or runtime.server_pidfd in ready:
                send_client_signal(pidfd, signal.SIGHUP)
                deadline = deadline or time.monotonic() + 3
            for number in events.drain():
                if number not in [signal.SIGCHLD, signal.SIGWINCH]:
                    send_client_signal(pidfd, number)
                    if number in [signal.SIGTERM, signal.SIGHUP]:
                        deadline = time.monotonic() + 3
            result = reap_client(pid)
            if result and result[0] == 'exited':
                code = result[1]
            if deadline is not None and time.monotonic() >= deadline:
                send_client_signal(pidfd, signal.SIGKILL)
    return code


def relay_pty(pid, pidfd, master, *, input_fd=0, output_fd=1, resize_fd=None,
              size_override=None, runtime=None):
    input_queue = bytearray()
    output_queue = bytearray()
    resize_queue = bytearray()
    flags = {fd: fcntl.fcntl(fd, fcntl.F_GETFL) for fd in {input_fd, output_fd, master} | ({resize_fd} if resize_fd is not None else set())}
    original_terminal = termios.tcgetattr(input_fd) if os.isatty(input_fd) else None
    input_open = master_open = True
    child_code = None
    shutdown_deadline = None
    output_idle_deadline = None
    peak = {'input': 0, 'output': 0}
    def restore_terminal():
        if original_terminal is not None:
            try:
                termios.tcsetattr(input_fd, termios.TCSANOW, original_terminal)
            except (OSError, termios.error):
                pass  # The outer terminal may already have hung up.
    def raw_terminal():
        if original_terminal is not None:
            tty.setraw(input_fd)
    def update_size():
        if original_terminal is not None and size_override is None:
            fcntl.ioctl(master, termios.TIOCSWINSZ, validated_size(winsize(input_fd)))
    def suspend(events):
        restore_terminal()
        try:
            signal.signal(signal.SIGTSTP, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGTSTP)
        finally:
            signal.signal(signal.SIGTSTP, events.handler)
            raw_terminal()
            send_client_signal(pidfd, signal.SIGCONT)
            update_size()
    try:
        for fd, previous in flags.items():
            fcntl.fcntl(fd, fcntl.F_SETFL, previous | os.O_NONBLOCK)
        raw_terminal()
        with Signals() as events:
            while True:
                readers = [events.readfd]
                if child_code is None:
                    readers.append(pidfd)
                if input_open and child_code is None and len(input_queue) < MAX_QUEUE:
                    readers.append(input_fd)
                if master_open and len(output_queue) < MAX_QUEUE:
                    readers.append(master)
                if resize_fd is not None:
                    readers.append(resize_fd)
                if runtime is not None and shutdown_deadline is None:
                    readers.extend([runtime.init_pidfd, runtime.server_pidfd])
                writers = ([master] if master_open and input_queue else []) + ([output_fd] if output_queue else [])
                readable, writable, _ = select.select(readers, writers, [], .2)
                now = time.monotonic()
                for number in events.drain():
                    if number == signal.SIGWINCH:
                        update_size()
                    elif number == signal.SIGTSTP:
                        send_client_signal(pidfd, number)
                        suspend(events)
                    elif number == signal.SIGCONT:
                        send_client_signal(pidfd, number)
                        update_size()
                    elif number != signal.SIGCHLD:
                        send_client_signal(pidfd, number)
                        if number in [signal.SIGHUP, signal.SIGTERM]:
                            input_open = False
                            shutdown_deadline = now + 3
                if runtime is not None and (runtime.init_pidfd in readable or runtime.server_pidfd in readable):
                    input_open = False
                    send_client_signal(pidfd, signal.SIGHUP)
                    shutdown_deadline = now + 3
                if resize_fd is not None and resize_fd in readable:
                    data = os.read(resize_fd, 4096)
                    if not data:
                        resize_fd = None
                    else:
                        resize_queue.extend(data)
                        require(len(resize_queue) <= 8192, 'Resize control record is too large')
                        while b'\n' in resize_queue:
                            line, _, rest = resize_queue.partition(b'\n')
                            resize_queue[:] = rest
                            message = json.loads(line)
                            fcntl.ioctl(master, termios.TIOCSWINSZ,
                                        validated_size(rows=message['rows'], cols=message['cols']))
                if input_fd in readable:
                    try:
                        data = os.read(input_fd, min(65536, MAX_QUEUE - len(input_queue)))
                    except BlockingIOError:
                        data = None
                    if data == b'':
                        input_open = False
                        shutdown_deadline = shutdown_deadline or now + 3
                    elif data:
                        input_queue.extend(data)  # No escape-byte filtering.
                if master in writable:
                    try:
                        sent = os.write(master, input_queue)
                        del input_queue[:sent]
                    except BlockingIOError:
                        pass
                    except OSError as error:
                        if error.errno not in [errno.EIO, errno.EPIPE]:
                            raise
                        master_open = False
                        input_queue.clear()
                if master in readable:
                    try:
                        data = os.read(master, min(65536, MAX_QUEUE - len(output_queue)))
                    except BlockingIOError:
                        data = None
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        data = b''
                    if data == b'':
                        master_open = False
                    elif data:
                        output_queue.extend(data)
                        output_idle_deadline = now + 1 if child_code is not None else None
                if output_fd in writable:
                    try:
                        sent = os.write(output_fd, output_queue)
                        del output_queue[:sent]
                    except BlockingIOError:
                        pass
                peak['input'] = max(peak['input'], len(input_queue))
                peak['output'] = max(peak['output'], len(output_queue))
                result = reap_client(pid) if child_code is None else None
                if result and result[0] == 'exited':
                    child_code = result[1]
                    input_open = False
                    input_queue.clear()
                    output_idle_deadline = output_idle_deadline or now + 1
                elif result and result[0] == 'stopped':
                    suspend(events)
                if shutdown_deadline is not None and now >= shutdown_deadline and child_code is None:
                    send_client_signal(pidfd, signal.SIGHUP)
                    if now >= shutdown_deadline + 1:
                        send_client_signal(pidfd, signal.SIGKILL)
                if child_code is not None and not output_queue and (not master_open or now >= output_idle_deadline):
                    return child_code, peak
    finally:
        restore_terminal()
        for fd, previous in flags.items():
            try:
                fcntl.fcntl(fd, fcntl.F_SETFL, previous)
            except OSError:
                pass
        if child_code is None:
            send_client_signal(pidfd, signal.SIGHUP)
            end = time.monotonic() + 2
            while time.monotonic() < end:
                result = reap_client(pid) if child_code is None else None
                if result and result[0] == 'exited':
                    break
                time.sleep(.02)
            else:
                send_client_signal(pidfd, signal.SIGKILL)
                os.waitpid(pid, 0)


def spawn_client(runtime, argv, environment, slave=None, master=None):
    runtime.alive()
    child = os.fork()
    if child == 0:
        try:
            runtime.child_check()
            reset_child_signals()
            os.setsid()
            if slave is not None:
                os.close(master)
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
                for fd in [0, 1, 2]:
                    os.dup2(slave, fd)
                if slave > 2:
                    os.close(slave)
            elif os.isatty(0):
                # CLI is deliberately noninteractive; attach owns its own PTY.
                null = os.open('/dev/null', os.O_RDONLY)
                os.dup2(null, 0)
                if null > 2:
                    os.close(null)
            executable = runtime.execfd
            runtime.close(except_fd=executable)
            os.execve(executable, argv, environment)
        except BaseException as error:
            os.write(2, ('native-client: child startup failed: ' + type(error).__name__ + '\n').encode())
            os._exit(127)
    return child, os.pidfd_open(child, 0)


def selftest():
    # Own synthetic sockets and PTYs only; no runtime namespace or tmux server.
    require(os.execve in os.supports_fd and hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'), 'Linux pidfd/fexecve support is required')
    size = validated_size(rows=31, cols=117)
    with tempfile.TemporaryDirectory() as folder:
        path = str(Path(folder) / 'owned.sock')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(path)
            server.listen(2)
            verify_socket_peer(path, os.getpid(), os.geteuid(), os.getegid())
            try:
                verify_socket_peer(path, os.getpid() + 1, os.geteuid(), os.getegid())
            except GuardError:
                pass
            else:
                raise AssertionError('Wrong socket peer was accepted')
    for raw in [bytes(8), struct.pack('HHHH', 1, 80, 0, 0)]:
        try:
            validated_size(raw)
        except GuardError:
            pass
        else:
            raise AssertionError('Invalid terminal size accepted')
    argv = client_arguments({'socket_logical': '/tmp/pinned'}, ['list-sessions'])
    require(argv[:6] == ['/usr/bin/tmux', '-N', '-u', '-S', '/tmp/pinned', '--'], 'Selected socket can be overridden')
    payload = bytes(range(256)) * 4096
    master, slave = open_private_pty(identity('/dev/pts'), size)
    child = os.fork()
    if child == 0:
        os.close(master)
        # Exercise the legal ordering in which the relay writes before the
        # child claims its terminal. The allocator already set the slave raw.
        if not select.select([slave], [], [], 10)[0]:
            os._exit(1)
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        header = fcntl.ioctl(slave, termios.TIOCGWINSZ, bytes(8))
        os.write(slave, header)
        count = 0
        while count < len(payload):
            data = os.read(slave, min(32768, len(payload) - count))
            offset = 0
            while offset < len(data):
                offset += os.write(slave, data[offset:])
            count += len(data)
        os.close(slave)
        os._exit(0)
    os.close(slave)
    pidfd = os.pidfd_open(child, 0)
    readfd, writefd = os.pipe()
    writer = os.fork()
    if writer == 0:
        os.close(readfd)
        offset = 0
        while offset < len(payload):
            offset += os.write(writefd, payload[offset:])
        os.close(writefd)
        os._exit(0)
    os.close(writefd)
    try:
        with tempfile.TemporaryFile() as output:
            code, peak = relay_pty(child, pidfd, master, input_fd=readfd, output_fd=output.fileno())
            output.seek(0)
            require(output.read() == size + payload and code == 0, 'PTY relay changed or truncated raw bytes')
        os.waitpid(writer, 0)
    finally:
        os.close(readfd)
        os.close(master)
        os.close(pidfd)
    print(json.dumps({'status': 'SELFTEST_PASS', 'raw_bytes': len(payload),
                      'ctrl_bracket_preserved': True, 'private_pty_allocator_exercised': True,
                      'winsize_preserved': True, 'queue_peaks': peak,
                      'wrong_socket_peer_rejected': True, 'invalid_geometry_rejected': True,
                      'namespace_entry_tested': False, 'managed_runtime_connected': False}))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--owner', type=Path)
    actions = parser.add_subparsers(dest='action', required=True)
    actions.add_parser('check')
    command = actions.add_parser('cli', help='Noninteractive native tmux command; stdout/stderr are unmodified')
    command.add_argument('arguments', nargs=argparse.REMAINDER)
    attach = actions.add_parser('attach', help='Private PTY; use the normal tmux prefix to detach')
    attach.add_argument('--session')
    attach.add_argument('--term', default=os.environ.get('TERM') or 'xterm-256color')
    attach.add_argument('--rows', type=int)
    attach.add_argument('--cols', type=int)
    attach.add_argument('--read-only', action='store_true')
    attach.add_argument('--ignore-size', action='store_true', help='Use native ignore-size client flag; do not modify window policies')
    attach.add_argument('--resize-fd', type=int, help='Optional separate FD with JSON lines {"rows":R,"cols":C} for pipe transports')
    actions.add_parser('selftest')
    args = parser.parse_args()
    if args.action == 'selftest':
        selftest()
        return 0
    require(args.owner is not None, '--owner is required')
    require(os.execve in os.supports_fd and hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'),
            'Linux pidfd/fexecve support is required')
    if args.action == 'attach' and args.resize_fd is not None:
        require(args.resize_fd > 2 and not os.isatty(args.resize_fd), '--resize-fd must be a separate nonterminal input descriptor')
        previous = fcntl.fcntl(args.resize_fd, fcntl.F_GETFD)
        fcntl.fcntl(args.resize_fd, fcntl.F_SETFD, previous | fcntl.FD_CLOEXEC)
    runtime = PinnedRuntime(args.owner)
    child = pidfd = master = slave = None
    old_child_signal = signal.getsignal(signal.SIGCHLD)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    try:
        if args.action == 'check':
            print(json.dumps({'status': 'OWNED_NATIVE_ARCH_RUNTIME_VERIFIED',
                              'init_host_pid': runtime.owner['init_host_pid'],
                              'server_host_pid': runtime.owner['server_host_pid'],
                              'server_inner_pid': runtime.server_inner_pid,
                              'pid_namespace': runtime.owner['pid_namespace'],
                              'mount_namespace': runtime.owner['mount_namespace'],
                              'client_time_namespace': runtime.server_time_namespace,
                              'host_root_used': True, 'private_devpts_verified': True,
                              'namespace_entered': False, 'pty_allocated': False}))
            return 0
        if args.action == 'cli':
            arguments = args.arguments[1:] if args.arguments[:1] == ['--'] else args.arguments
            argv = client_arguments(runtime.owner, arguments)
            environment = client_environment()
        else:
            require(args.resize_fd is None or args.resize_fd > 2, '--resize-fd must be a separate descriptor above 2')
            initial = validated_size(winsize(0) if os.isatty(0) else None, args.rows, args.cols)
            argv = client_arguments(runtime.owner, None, session=args.session, readonly=args.read_only, ignore_size=args.ignore_size)
            environment = client_environment(args.term)
        runtime.enter()
        if args.action == 'attach':
            master, slave = open_private_pty(runtime.pts_identity, initial)
        child, pidfd = spawn_client(runtime, argv, environment, slave, master)
        if slave is not None:
            os.close(slave)
            slave = None
        if args.action == 'cli':
            return wait_cli(child, pidfd, runtime)
        result, _ = relay_pty(child, pidfd, master, resize_fd=args.resize_fd,
                              size_override=initial if args.rows is not None else None, runtime=runtime)
        return result
    finally:
        if child is not None and pidfd is not None:
            # A startup/signal error outside the relay must not orphan our client.
            result = reap_client(child)
            if result is None or result[0] != 'exited':
                send_client_signal(pidfd, signal.SIGTERM)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    result = reap_client(child)
                    if result and result[0] == 'exited':
                        break
                    time.sleep(.02)
                else:
                    send_client_signal(pidfd, signal.SIGKILL)
                    try:
                        os.waitpid(child, 0)
                    except ChildProcessError:
                        pass
        for fd in [slave, master, pidfd]:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        runtime.close()
        signal.signal(signal.SIGCHLD, old_child_signal)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (GuardError, OSError, ValueError, KeyError) as error:
        print('native-client: ' + str(error), file=sys.stderr)
        raise SystemExit(2)
