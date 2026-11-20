"""Own the freezer and worker lifetime for one native save.

The watchdog shares the caller's open flock description across fork. It joins
the instance's systemd unit outside the apps cgroup so a dead login session
does not take it with the controller. Workers inherit a separate cgroup before
exec; nsenter forks and CRIU's own setsid do not escape that cgroup.
"""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import secrets
import signal
import subprocess
import time

DUMP_GRACE_SECONDS = 240  # 180 s CRIU dump timeout plus cleanup time.
DIR_FLAGS = os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW


def read_at(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory)
    with os.fdopen(fd) as stream:
        return stream.read()


def write_at(directory, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def event(directory, key):
    return dict(line.split() for line in read_at(directory, 'cgroup.events').splitlines())[key]


def check_running(apps):
    if read_at(apps, 'cgroup.freeze').strip() != '0' or event(apps, 'frozen') != '0':
        raise RuntimeError('Application cgroup already frozen or changing state')


def change_freeze(apps, value):
    write_at(apps, 'cgroup.freeze', str(value).encode())
    deadline = time.monotonic() + 5
    while event(apps, 'frozen') != str(value):
        if time.monotonic() >= deadline:
            raise TimeoutError('Owned application freezer did not settle')
        time.sleep(.01)


def rollback(workers, apps, armed, *, grace=True):
    # CRIU may be tracing the applications. Let a healthy in-flight dump
    # complete its normal detach/cure path even if its caller has disappeared.
    if armed and grace:
        deadline = time.monotonic() + DUMP_GRACE_SECONDS
        while event(workers, 'populated') != '0' and time.monotonic() < deadline:
            time.sleep(.05)
    if event(workers, 'populated') != '0':
        write_at(workers, 'cgroup.kill', b'1')
        while event(workers, 'populated') != '0':
            time.sleep(.01)
    if armed:
        change_freeze(apps, 0)


class Lease:
    def __init__(self, apps, workers, channel):
        self.apps = apps
        self.workers = workers
        self.channel = channel
        self.armed = False
        self.released = False

    def arm(self):
        """Claim rollback before either the controller or its worker requests freeze."""
        check_running(self.apps)
        # Arm rollback before the first write, including a failed freeze wait.
        os.write(self.channel, b'F')
        self.armed = True

    def freeze(self):
        self.arm()
        change_freeze(self.apps, 1)

    def child_options(self, namespace_fds):
        # Keep a dying terminal or caller process group from signalling a dump.
        return {'pass_fds': (*namespace_fds, self.workers, self.channel),
                'preexec_fn': self.enroll_child, 'start_new_session': True,
                'stdin': subprocess.DEVNULL}

    def enroll_child(self):
        # Called between fork and exec by the single-threaded controller. Pass
        # both fds explicitly: even if the parent is killed before enrollment,
        # the child keeps the EOF lease until it joins or exits.
        write_at(self.workers, 'cgroup.procs', b'0')
        os.close(self.channel)
        os.close(self.workers)


def watch(service, workers, apps, control, ready, grace):
    os.setsid()
    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGQUIT):
        signal.signal(signum, signal.SIG_IGN)
    write_at(service, 'cgroup.procs', b'0')
    os.write(ready, b'R')
    os.close(ready)
    armed = False
    try:
        while True:
            message = os.read(control, 1)
            if not message:
                break
            if message != b'F' or armed:
                raise RuntimeError('Invalid native save lease protocol')
            armed = True
    finally:
        rollback(workers, apps, armed, grace=grace)


@contextmanager
def watchdog(service, workers, apps, remove_workers=None, *, grace=True):
    control, channel = os.pipe2(os.O_CLOEXEC)
    ready, notify = os.pipe2(os.O_CLOEXEC)
    try:
        child = os.fork()
    except BaseException:
        for fd in (control, channel, ready, notify):
            os.close(fd)
        raise
    if child == 0:
        os.close(channel)
        os.close(ready)
        try:
            watch(service, workers, apps, control, notify, grace)
            if remove_workers is not None:
                remove_workers()
        except BaseException:
            os._exit(1)
        os._exit(0)

    os.close(control)
    os.close(notify)
    lease = Lease(apps, workers, channel)
    try:
        if os.read(ready, 1) != b'R':
            raise RuntimeError('Native save watchdog could not enroll in the instance unit')
        yield lease
    finally:
        os.close(ready)
        os.close(channel)
        _, status = os.waitpid(child, 0)
        if status:
            rollback(workers, apps, lease.armed, grace=grace)
            lease.released = lease.armed
            raise RuntimeError('Native save watchdog failed; controller performed rollback')
        lease.released = lease.armed


@contextmanager
def guarded_save(pin):
    owner = pin.owner
    pathname = Path(owner['app_cgroup_host_path'])
    expected_unit = 'arch-m2m-native-' + Path(owner['instance']).name + '.service'
    if (owner['service_unit'] != expected_unit
            or pathname != Path('/sys/fs/cgroup/system.slice') / expected_unit / 'apps'):
        raise RuntimeError('Unexpected native service cgroup')
    with ExitStack() as stack:
        def directory(path, parent=None):
            fd = os.open(path, DIR_FLAGS, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd
        service = directory(pathname.parent)
        apps = directory('apps', service)
        info = os.fstat(apps)
        if {'dev': info.st_dev, 'ino': info.st_ino} != owner['app_cgroup_identity']:
            raise RuntimeError('Application cgroup identity differs')
        check_running(apps)
        name = 'save-workers-' + secrets.token_hex(12)
        os.mkdir(name, dir_fd=service)
        try:
            workers = directory(name, service)
        except BaseException:
            os.rmdir(name, dir_fd=service)
            raise

        def remove_workers():
            try:
                present = os.stat(name, dir_fd=service, follow_symlinks=False)
            except FileNotFoundError:
                return
            if not os.path.samestat(present, os.fstat(workers)):
                raise RuntimeError('Save worker group was replaced')
            os.rmdir(name, dir_fd=service)

        stack.callback(remove_workers)
        # Fail before freezing on kernels without writable cgroup.kill.
        fd = os.open('cgroup.kill', os.O_WRONLY | os.O_CLOEXEC, dir_fd=workers)
        os.close(fd)
        with watchdog(service, workers, apps, remove_workers) as lease:
            yield lease
