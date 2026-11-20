"""Failure paths for the native operator. No managed processes or real freezer."""
import contextlib
import fcntl
import io
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import tempfile
import runpy
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/runtime'))
import host_control
import save_guard


def until(condition, message):
    deadline = time.monotonic() + 8
    while not condition():
        if time.monotonic() >= deadline:
            raise TimeoutError(message)
        time.sleep(.01)


def set_events(group, data):
    """Update the emulated kernel state without partial regular-file reads."""
    update = group / 'test-events.new'
    update.write_text(data)
    update.replace(group / 'cgroup.events')


class NativeSaveGuardTests(unittest.TestCase):
    def test_dead_controller_allows_an_armed_worker_to_finish(self):
        self.exercise_controller_death(graceful=True)

    def test_dead_controller_cancels_a_stuck_worker_after_grace(self):
        self.exercise_controller_death(graceful=False)

    def exercise_controller_death(self, *, graceful):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            service, apps, workers = [base / n for n in ('service', 'apps', 'workers')]
            for group in (service, apps, workers):
                group.mkdir()
                (group / 'cgroup.procs').write_text('')
            (workers / 'cgroup.events').write_text('populated 1\n')
            (workers / 'cgroup.kill').write_bytes(b'0')
            (apps / 'cgroup.freeze').write_bytes(b'0')
            (apps / 'cgroup.events').write_text('frozen 0\n')
            lockfile = base / 'runtime.lock'
            lockfile.touch()
            pid = os.fork()
            if pid == 0:
                try:
                    lock = os.open(lockfile, os.O_RDWR)
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    save_guard.DUMP_GRACE_SECONDS = 5 if graceful else .2
                    dirs = [os.open(p, save_guard.DIR_FLAGS) for p in (service, workers, apps)]
                    with save_guard.watchdog(*dirs) as lease:
                        lease.freeze()
                        # The synthetic worker exits on an explicit finish signal,
                        # simulating successful CRIU detach before the thaw.
                        script = """import pathlib, sys, time
root = pathlib.Path(sys.argv[1])
end = time.monotonic() + 25
while not (root / 'finish').exists() and time.monotonic() < end:
    time.sleep(.01)
(root / 'cured').touch()
"""
                        child = subprocess.Popen([sys.executable, '-I', '-c', script, str(base)],
                                                 **lease.child_options(()))
                        (base / 'ready').write_text(str(child.pid))
                        child.wait(timeout=28)
                    os._exit(0)
                except BaseException:
                    os._exit(1)

            worker = None
            try:
                until(lambda: (apps / 'cgroup.freeze').read_bytes() == b'1', 'freeze was not requested')
                set_events(apps, 'frozen 1\n')
                until(lambda: (base / 'ready').exists() and (base / 'ready').stat().st_size, 'worker not ready')
                worker_pid = int((base / 'ready').read_text())
                worker = os.pidfd_open(worker_pid)
                self.assertEqual(os.getsid(worker_pid), worker_pid)
                self.assertEqual((workers / 'cgroup.procs').read_text(), '0')
                # Change the visible path while the pinned original remains.
                pinned = apps.rename(base / 'initial-group')
                apps.mkdir()
                (apps / 'cgroup.freeze').write_bytes(b'1')
                killed_at = time.monotonic()
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                pid = None
                self.assertEqual((pinned / 'cgroup.freeze').read_text(), '1')
                with lockfile.open('rb') as reader:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    if graceful:
                        (base / 'finish').touch()
                    else:
                        until(lambda: (workers / 'cgroup.kill').read_bytes() == b'1', 'stuck worker was not cancelled')
                        self.assertGreaterEqual(time.monotonic() - killed_at, .19)
                        signal.pidfd_send_signal(worker, signal.SIGKILL)
                    self.assertTrue(select.select([worker], [], [], 3)[0])
                    self.assertEqual((base / 'cured').exists(), graceful)
                    self.assertEqual((pinned / 'cgroup.freeze').read_text(), '1')
                    set_events(workers, 'populated 0\n')
                    until(lambda: (pinned / 'cgroup.freeze').read_text() == '0', 'pinned cgroup did not thaw')
                    set_events(pinned, 'frozen 0\n')
                    def unlocked():
                        try:
                            fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            return True
                        except BlockingIOError:
                            return False
                    until(unlocked, 'watchdog retained operation after thaw')
                self.assertEqual((apps / 'cgroup.freeze').read_text(), '1')
                self.assertEqual((workers / 'cgroup.kill').read_text(), '0' if graceful else '1')
            finally:
                if pid is not None:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                if worker is not None:
                    if not select.select([worker], [], [], 0)[0]:
                        signal.pidfd_send_signal(worker, signal.SIGKILL)
                    os.close(worker)
                set_events(workers, 'populated 0\n')
                for where in (base / 'initial-group', apps):
                    if where.exists():
                        set_events(where, 'frozen 0\n')

    def test_already_frozen_or_requested_freeze_is_refused_before_operation(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            fd = os.open(p, save_guard.DIR_FLAGS)
            try:
                for request, current in [('1', '0'), ('0', '1'), ('1', '1')]:
                    (p / 'cgroup.freeze').write_text(request)
                    (p / 'cgroup.events').write_text('frozen ' + current + '\n')
                    with self.assertRaisesRegex(RuntimeError, 'already frozen'):
                        save_guard.check_running(fd)
                    self.assertEqual((p / 'cgroup.freeze').read_text(), request)
            finally:
                os.close(fd)

    def test_mapped_backup_required_even_if_named_file_matches(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            named = root / 'live-cache'
            named.write_bytes(b'public mapped data')
            named.chmod(0o644)
            checkpoint = root / 'checkpoint'
            saved = checkpoint / 'mapped-data' / named.relative_to('/')
            saved.parent.mkdir(parents=True)
            saved.write_bytes(named.read_bytes())
            saved.chmod(0o644)
            entry = {str(named): {'path': str(named), 'elf': False, 'type':stat.S_IFREG,
                                  'mode':0o644, 'uid':os.getuid(), 'gid':os.getgid(),
                                  'bytes':named.stat().st_size, 'sha256':host_control.sha(named)}}
            host_control.verify_mapped_backups(checkpoint, entry)
            saved.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'metadata'):
                host_control.verify_mapped_backups(checkpoint, entry)
            saved.chmod(0o644)
            saved.write_bytes(b'z' * named.stat().st_size)
            with self.assertRaisesRegex(ValueError, 'content'):
                host_control.verify_mapped_backups(checkpoint, entry)
            saved.unlink()
            with self.assertRaisesRegex(ValueError, 'membership'):
                host_control.verify_mapped_backups(checkpoint, entry)
            saved.symlink_to(named)
            with self.assertRaisesRegex(ValueError, 'Invalid'):
                host_control.verify_mapped_backups(checkpoint, entry)

    def test_catalog_defers_toolkit_revision_decision_to_verify(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cp = root / 'checkpoints/previous'
            cp.mkdir(parents=True)
            (cp / 'manifest.private.json').write_text(json.dumps({
                'status': 'DUMPED_LEAVE_RUNNING', 'application_count': 4,
                'toolkit_profile': {'older.py': '0' * 64}}))
            (cp / 'validation-gate.json').write_text('{"production_ready":true}')
            catalogs = runpy.run_path(str(ROOT / 'src/frontends/arch-m2m'))['catalogs']
            output = io.StringIO()
            with patch.dict(catalogs.__globals__, BASE=root, DEFAULT=root/'default'), contextlib.redirect_stdout(output):
                catalogs('checkpoints')
            self.assertIn('previous\tneeds-verify\t4', output.getvalue())

    def test_toolkit_compatibility_keeps_archived_and_installed_checks_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cp = root / 'checkpoint'
            toolkit = cp / 'toolkit'
            toolkit.mkdir(parents=True)
            runtime = root / 'runtime'
            runtime.mkdir()
            current = {}
            for name in host_control.snapshot_worker.TOOLKIT_FILES:
                contents = b'public current ' + name.encode()
                (runtime / name).write_bytes(contents)
                current[name] = hashlib.sha256(contents).hexdigest()
            (root / 'initialization.json').write_text(json.dumps({'runtime_sources':current}))
            (toolkit / 'old.py').write_bytes(b'older controlled fixture')
            old = {'old.py': host_control.sha(toolkit / 'old.py')}
            manifest = {'toolkit_profile':old,'toolkit_bundle_schema':'arch-m2m-native-toolkit-v1'}
            fingerprint = hashlib.sha256(json.dumps(old,sort_keys=True,separators=(',',':')).encode()).hexdigest()
            with patch.object(host_control,'BASE',root):
                with self.assertRaisesRegex(ValueError,'Unsupported checkpoint toolkit'):
                    host_control.verify_toolkit_revision(cp,manifest,'dynamic')
                with patch.object(host_control,'PREVIOUS_TOOLKITS',{fingerprint}):
                    host_control.verify_toolkit_revision(cp,manifest,'dynamic')
                    (toolkit / 'old.py').write_bytes(b'different')
                    with self.assertRaisesRegex(ValueError,'Captured toolkit bytes'):
                        host_control.verify_toolkit_revision(cp,manifest,'dynamic')
                    (runtime / 'save_guard.py').write_bytes(b'different')
                    with self.assertRaisesRegex(ValueError,'Initialized native toolkit'):
                        host_control.verify_toolkit_revision(cp,manifest,'dynamic')


if __name__ == '__main__':
    unittest.main()
