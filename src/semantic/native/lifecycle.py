"""Ownership of namespace workers and transient constructor startup."""
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

from runtime import save_guard
from ..errors import OwnershipError


def need(value, message):
    if not value:
        raise OwnershipError(message)


def application_group(factory):
    """Identify the delegated parent before creating any worker subgroup."""
    case, owner = factory.case, factory.owner
    if 'service_unit' in owner:
        unit = 'arch-m2m-semantic-' + case.name + '.service'
        need(case.parent == Path('/srv/arch-m2m/semantic/instances') and owner['service_unit'] == unit,
             'Worker instance service identity differs')
        service = Path('/sys/fs/cgroup/system.slice') / unit
        need(Path(f"/proc/{owner['init_pid']}/cgroup").read_text().strip() == '0::/system.slice/' + unit,
             'Worker supervisor is outside its dedicated service')
        group = service / 'apps'
    else:
        need(case.parent == Path('/work/semantic/native') and
             b'/work/tools/lab_init.py' in Path('/proc/1/cmdline').read_bytes().split(b'\0'),
             'Worker must run in its dedicated integration environment')
        group = Path('/sys/fs/cgroup') / (case.name + '-apps')
    record = json.loads((case / 'clock-proof.json').read_bytes())
    need(str(group) == record['app_cgroup'], 'Worker application cgroup differs')
    return group


@contextmanager
def worker_scope(factory, freeze_policy):
    """Contain nsenter and all its descendants until cancellation has completed.

    The forked guard inherits the public caller's operation lock, when present.
    Enrollment happens before nsenter can fork into the instance PID namespace.
    """
    need(freeze_policy in (None, 'export', 'dump'), 'Unknown worker freezer policy')
    factory.assert_owned()
    group = application_group(factory)
    with ExitStack() as stack:
        def directory(path, parent=None):
            fd = os.open(path, save_guard.DIR_FLAGS, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd
        service = directory(group.parent)
        apps = directory(group.name, service)
        need(os.path.samestat(group.stat(), os.fstat(apps)), 'Worker freezer was replaced')
        factory.assert_owned()
        nonce = 'semantic-workers-' + secrets.token_hex(12)
        os.mkdir(nonce, mode=0o700, dir_fd=service)
        try:
            workers = directory(nonce, service)
        except BaseException:
            os.rmdir(nonce, dir_fd=service)
            raise

        def remove_workers():
            try:
                entry = os.stat(nonce, dir_fd=service, follow_symlinks=False)
            except FileNotFoundError:
                return
            need(os.path.samestat(entry, os.fstat(workers)), 'Worker cgroup was replaced')
            os.rmdir(nonce, dir_fd=service)

        stack.callback(remove_workers)
        fd = os.open('cgroup.kill', os.O_WRONLY | os.O_CLOEXEC, dir_fd=workers)
        os.close(fd)
        with save_guard.watchdog(service, workers, apps, remove_workers,
                                 grace=freeze_policy == 'dump') as lease:
            if freeze_policy is not None:
                lease.arm()
            yield lease.child_options(())


def run_worker_tree(factory, command, freeze_policy, kwargs):
    with worker_scope(factory, freeze_policy) as options:
        return subprocess.run(command, check=True, **kwargs, **options)


def unit_properties(unit):
    result = subprocess.run(['/usr/bin/systemctl', 'show', unit,
                             '--property=Id,Description,InvocationID,LoadState'],
                            capture_output=True, text=True, timeout=10)
    props = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    if result.returncode and props.get('LoadState') != 'not-found':
        result.check_returncode()
    return props


def owned_invocation(unit, description):
    props = unit_properties(unit)
    if props.get('LoadState') == 'not-found' or props.get('Description') != description:
        return None
    need(props.get('Id') == unit and re.fullmatch(r'[0-9a-f]{32}', props.get('InvocationID', '')),
         'Unexpected constructor invocation')
    return props['InvocationID']


@contextmanager
def starting_service(case, unit, arguments):
    """The main launcher kills its own PID1 unless this flock is committed.

    The per-attempt description identifies a started unit even when systemd-run
    is interrupted before returning its result. A service that starts late also
    sees the released, uncommitted lease and exits.
    """
    description = 'arch-m2m semantic startup ' + secrets.token_hex(16)
    fd = os.open(case / 'startup.lock', os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    invocation = None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        subprocess.run(['/usr/bin/systemd-run', '--description=' + description, *arguments],
                       check=True, capture_output=True, timeout=45)
        invocation = owned_invocation(unit, description)
        need(invocation is not None, 'Fresh constructor service was not enrolled')
        yield invocation
        need(owned_invocation(unit, description) == invocation, 'Fresh constructor service was replaced')
        need(os.write(fd, b'R') == 1, 'Could not commit constructor startup')
    except BaseException:
        # Release the uncommitted lock before waiting for the service-side
        # launcher to reap its own PID1. This also works after owner write errors.
        try:
            os.ftruncate(fd, 0)
        finally:
            os.close(fd)
            fd = -1
        # The service-side launcher owns the original child PID and waits for
        # its exit. A later invocation could reuse this unit name; never signal
        # it by name. Wait only for this attempt's service to finish cleanup.
        deadline = time.monotonic() + 40
        while True:
            current = owned_invocation(unit, description)
            if current is None or invocation is not None and current != invocation:
                break
            need(time.monotonic() < deadline, 'Constructor service failed to finish startup rollback')
            time.sleep(.05)
        raise
    finally:
        if fd >= 0:
            os.close(fd)
