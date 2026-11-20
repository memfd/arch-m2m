"""Source/target identity guards and signal-free register inspection.

Only the owning coordinator can create a guard. Registers are transient input
to a source-boundary verifier and are never serialized as restoration state.
"""
import ctypes
import hashlib
import os
from pathlib import Path
import select
import signal
import sys
import time

from .errors import OwnershipError, UnsupportedState


def need(condition, message):
    if not condition:
        raise OwnershipError(message)


def stat(pid):
    parts = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return {'pid': pid, 'state': parts[0], 'ppid': int(parts[1]), 'pgid': int(parts[2]),
            'sid': int(parts[3]), 'tty_nr': int(parts[4]), 'tpgid': int(parts[5]),
            'start_ticks': parts[19]}


def fields(pid):
    return {name: value.strip() for name, value in
            (line.split(':', 1) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line)}


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


class ProcessGuard:
    def __init__(self, pid, *, expected_exe_sha256, group=None, fresh_marker=None, publication_marker=None):
        self.pid = int(pid)
        self.boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.start_ticks = stat(self.pid)['start_ticks']
        self.exe_sha256 = expected_exe_sha256
        self.namespaces = {name: os.readlink(f'/proc/{self.pid}/ns/{name}') for name in ['pid', 'mnt', 'time']}
        self.root_identity = self._identity(f'/proc/{self.pid}/root')
        self.group = Path(group) if group else None
        self.group_identity = self._identity(self.group) if self.group else None
        self.pidfd = os.pidfd_open(self.pid)
        self.fresh_marker = Path(fresh_marker) if fresh_marker else None
        self.publication_marker = (Path(publication_marker) if publication_marker else
                                   self.fresh_marker.parent / 'semantic-activated.json' if self.fresh_marker else None)
        self.boundary = None
        self.registers = None
        self.capture_epoch = None
        self.tracer_pid = 0
        self.assert_owned()

    @staticmethod
    def _identity(path):
        info = Path(path).stat()
        return info.st_dev, info.st_ino

    def assert_owned(self):
        need(not select.select([self.pidfd], [], [], 0)[0], 'Owned application exited')
        need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == self.boot_id,
             'Process guard belongs to another boot')
        need(stat(self.pid)['start_ticks'] == self.start_ticks, 'Process start identity changed')
        need(all(os.readlink(f'/proc/{self.pid}/ns/{name}') == value for name, value in self.namespaces.items()),
             'Process namespace changed')
        need(self._identity(f'/proc/{self.pid}/root') == self.root_identity, 'Process root changed')
        need(len(list(Path(f'/proc/{self.pid}/task').iterdir())) == 1, 'Multithreaded applications are unsupported')
        need(int(fields(self.pid)['TracerPid']) == self.tracer_pid, 'Application has another tracer')
        need(digest(f'/proc/{self.pid}/exe') == self.exe_sha256, 'Application executable differs from adapter')
        if self.group:
            need(self._identity(self.group) == self.group_identity, 'Application cgroup was replaced')
            need(self.pid in {int(value) for value in (self.group / 'cgroup.procs').read_text().split()},
                 'Application left its owned cgroup')

    def assert_quiescent(self):
        self.assert_owned()
        need(self.group is not None and 'frozen 1' in (self.group / 'cgroup.events').read_text(),
             'Source must be frozen by its owning capture operation')

    def assert_boundary(self, name):
        self.assert_quiescent()
        need(self.capture_epoch is not None and self.registers is not None,
             'No register certificate belongs to the current source capture')
        need(callable(self.boundary), 'Source continuation boundary has not been independently certified')
        return self.boundary(name)

    def assert_fresh(self):
        self.assert_owned()
        need(self.fresh_marker is not None and self.fresh_marker.is_file(), 'Fresh target provenance is absent')
        need(not self.fresh_marker.with_suffix('.started').exists(), 'This target already attempted hydration')

    def assert_unpublished_target(self):
        self.assert_owned()
        need(self.fresh_marker is not None and self.fresh_marker.is_file() and
             self.publication_marker is not None and not self.publication_marker.exists(),
             'Kernel resource mutation requires an unpublished target transaction')

    def begin_import(self):
        self.assert_fresh()
        descriptor = os.open(self.fresh_marker.with_suffix('.started'),
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(b'owned fresh target hydration started\n')
            stream.flush()
            os.fsync(stream.fileno())

    def close(self):
        if self.pidfd is not None:
            os.close(self.pidfd)
            self.pidfd = None


class Registers(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in
                'r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs'.split()]


class RegisterStop:
    """Read registers of one owned source without SIGSTOP or inferior calls."""
    SEIZE, INTERRUPT, GETREGS, DETACH = 0x4206, 0x4207, 12, 17

    def __init__(self, guard):
        self.guard = guard
        self.attached = False
        self.stopped = False
        self.forward_signal = 0
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ptrace.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        self.libc.ptrace.restype = ctypes.c_long

    def call(self, request, data=None):
        ctypes.set_errno(0)
        result = self.libc.ptrace(request, self.guard.pid, None, data)
        if result == -1 and ctypes.get_errno():
            raise OSError(ctypes.get_errno(), 'Owned source register inspection failed')
        return result

    def stop(self):
        self.guard.assert_owned()
        before = stat(self.guard.pid)
        need(before['state'] not in ['T', 't', 'Z', 'X'], 'Source is not a running input waiter')
        self.call(self.SEIZE)  # Deliberately no PTRACE_O_EXITKILL on a source.
        self.attached = True
        self.guard.tracer_pid = os.getpid()
        self.call(self.INTERRUPT)
        deadline = time.monotonic() + 5
        while True:
            pid, status = os.waitpid(self.guard.pid, os.WNOHANG | 0x40000000)
            if pid:
                need(os.WIFSTOPPED(status), 'Source exited during register inspection')
                self.stopped = True
                event, number = status >> 16, os.WSTOPSIG(status)
                if event != 128 or number != signal.SIGTRAP:
                    self.forward_signal = number if event == 0 else 0
                    raise UnsupportedState('Concurrent source signal/group stop; capture refused')
                break
            need(time.monotonic() < deadline, 'Source register inspection timed out')
            time.sleep(.005)
        values = Registers()
        self.call(self.GETREGS, ctypes.cast(ctypes.byref(values), ctypes.c_void_p))
        result = {name: int(getattr(values, name)) for name, _ in values._fields_}
        for key in ['rax', 'orig_rax']:
            if result[key] >= 1 << 63:
                result[key] -= 1 << 64
        # A completed read may have important unconsumed local stack data.
        need(result['orig_rax'] == 0 and result['rax'] in [-4, -512, -513, -514, -516],
             'Nano must be interrupted in a blocked native read')
        self.guard.registers = result
        return result

    def detach(self):
        if not self.attached:
            return
        if not self.stopped:
            # Stop only the tracer relationship we established before detaching.
            self.call(self.INTERRUPT)
            deadline = time.monotonic() + 5
            while True:
                pid, status = os.waitpid(self.guard.pid, os.WNOHANG | 0x40000000)
                if pid:
                    need(os.WIFSTOPPED(status), 'Owned source exited before detach')
                    self.stopped = True
                    if status >> 16 == 0:
                        self.forward_signal = os.WSTOPSIG(status)
                    break
                need(time.monotonic() < deadline, 'Owned source could not detach cleanly')
                time.sleep(.005)
        self.call(self.DETACH, ctypes.c_void_p(self.forward_signal))
        self.attached = False
        self.guard.tracer_pid = 0


class CaptureFreeze:
    def __init__(self, group, guards, register_guards=()):
        self.group = Path(group)
        self.identity = ProcessGuard._identity(self.group)
        self.guards = list(guards)
        self.register_guards = list(register_guards)
        self.stops = []
        self.requested = False

    def wait(self, frozen):
        deadline = time.monotonic() + 8
        while ('frozen ' + str(frozen)) not in (self.group / 'cgroup.events').read_text():
            need(time.monotonic() < deadline, 'Owned source freezer did not settle')
            time.sleep(.01)

    def assert_membership(self):
        need(ProcessGuard._identity(self.group) == self.identity, 'Capture cgroup changed')
        expected = {guard.pid for guard in self.guards}
        members = {int(pid) for pid in (self.group / 'cgroup.procs').read_text().split()}
        need(members == expected, 'Capture must own the complete application group')

    def __enter__(self):
        need(ProcessGuard._identity(self.group) == self.identity, 'Capture cgroup changed')
        need('frozen 0' in (self.group / 'cgroup.events').read_text(), 'Source is already frozen')
        self.assert_membership()
        try:
            epoch = object()
            for guard in self.guards:
                guard.registers = None
                guard.capture_epoch = epoch
            for guard in self.register_guards:
                stop = RegisterStop(guard)
                self.stops.append(stop)
                stop.stop()
            self.requested = True
            (self.group / 'cgroup.freeze').write_text('1')
            # Trace-stop tasks enter the already requested freezer before any
            # userspace continuation. No group-stop or source call is injected.
            for stop in reversed(self.stops):
                stop.detach()
            self.wait(1)
            self.assert_membership()
            for guard in self.guards:
                guard.assert_quiescent()
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def __exit__(self, exc_type, exc, traceback):
        failure = None
        try:
            for stop in reversed(self.stops):
                try:
                    stop.detach()
                except BaseException as error:
                    failure = error
        finally:
            try:
                if self.requested:
                    need(ProcessGuard._identity(self.group) == self.identity, 'Cannot thaw a replaced cgroup')
                    try:
                        if exc_type is None:
                            self.assert_membership()
                    finally:
                        (self.group / 'cgroup.freeze').write_text('0')
                        self.wait(0)
                        self.requested = False
            finally:
                for guard in self.guards:
                    guard.registers = None
                    guard.capture_epoch = None
        if failure:
            raise failure
