"""Semantic enrollment, freeze and cancellation failure boundaries."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from semantic import linux
from semantic.errors import InvalidState, OwnershipError
from semantic.native import lifecycle
from semantic.ownership import CaptureFreeze
from runtime import save_guard


class FreezeTests(unittest.TestCase):
    def make(self, root):
        (root / 'cgroup.procs').write_text('100\n')
        (root / 'cgroup.freeze').write_text('0')
        (root / 'cgroup.events').write_text('frozen 0\n')
        guard = types.SimpleNamespace(pid=100, assert_quiescent=Mock())
        return CaptureFreeze(root, [guard])

    def test_extra_member_between_request_and_confirmed_freeze_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            freeze = self.make(root)
            def complete(value):
                (root / 'cgroup.events').write_text(f'frozen {value}\n')
                if value:
                    (root / 'cgroup.procs').write_text('100\n101\n')
            with patch.object(freeze, 'wait', complete):
                with self.assertRaisesRegex(OwnershipError, 'complete application group'):
                    with freeze:
                        self.fail('unexpected capture')
            self.assertEqual((root / 'cgroup.freeze').read_text(), '0')

    def test_final_membership_rejects_loss_and_still_thaws(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            freeze = self.make(root)
            with patch.object(freeze, 'wait', lambda value: (root/'cgroup.events').write_text(f'frozen {value}\n')):
                with self.assertRaisesRegex(OwnershipError, 'complete application group'):
                    with freeze:
                        (root / 'cgroup.procs').write_text('')
            self.assertEqual((root / 'cgroup.freeze').read_text(), '0')

    def test_idle_fifo_never_waits_for_a_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / 'histfile'
            os.mkfifo(fifo)
            code = """from semantic import resources
from semantic.errors import InvalidState
import sys
try: resources.file_fingerprint(sys.argv[1])
except InvalidState as error: print(error)
else: raise SystemExit('FIFO accepted')"""
            result = subprocess.run([sys.executable, '-B', '-c', code, str(fifo)], cwd=ROOT/'src',
                                    capture_output=True, text=True, timeout=5, check=True)
            self.assertIn('regular single-link', result.stdout)


class LifecycleTests(unittest.TestCase):
    def test_timeout_kills_worker_scope_before_return_to_source(self):
        events = []
        @contextmanager
        def watch(_service, workers, apps, cleanup, *, grace):
            def record(*args, **kwargs):
                events.append(('enrolled', workers, apps, grace))
                return {'preexec_fn': lambda: None}
            lease = types.SimpleNamespace(arm=lambda: events.append('armed'), child_options=record)
            try:
                yield lease
            finally:
                events.append('drained')
                cleanup()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp);apps = root/'apps';apps.mkdir()
            task = types.SimpleNamespace(assert_owned=Mock())
            open_file = os.open
            def open_emulated(name, flags, *args, **kwargs):
                if name == 'cgroup.kill':
                    flags |= os.O_CREAT
                return open_file(name, flags, *args, **kwargs)
            # In a kernel cgroup these virtual control files vanish with rmdir.
            rmdir = os.rmdir
            def remove(name, *, dir_fd):
                os.unlink(f'{name}/cgroup.kill', dir_fd=dir_fd)
                rmdir(name, dir_fd=dir_fd)
            def run(*args, **kwargs):
                self.assertTrue(callable(kwargs['preexec_fn']))
                raise subprocess.TimeoutExpired('owned-worker', 5)
            with patch.object(lifecycle, 'application_group', return_value=apps), \
                 patch.object(lifecycle.os, 'open', side_effect=open_emulated), \
                 patch.object(lifecycle.os, 'rmdir', side_effect=remove), \
                 patch.object(save_guard, 'watchdog', watch), patch.object(subprocess, 'run', run):
                with self.assertRaises(subprocess.TimeoutExpired):
                    lifecycle.run_worker_tree(task, ['nsenter'], 'export', {'timeout': 5})
            self.assertEqual(events[0], 'armed')
            self.assertEqual(events[1][0], 'enrolled')
            self.assertFalse(events[1][-1])  # Semantic export permits immediate cancellation.
            self.assertEqual(events[2:], ['drained'])
            self.assertEqual(list(root.iterdir()), [apps])

    def test_startup_lease_rolls_back_on_owner_write_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            seen = []
            invocation = 'b' * 32
            def observe(unit, description):
                seen.append(description)
                return invocation if len(seen) < 3 else None
            with patch.object(lifecycle, 'owned_invocation', side_effect=observe), \
                 patch.object(subprocess, 'run') as run:
                with self.assertRaisesRegex(OSError, 'disk full'):
                    with lifecycle.starting_service(case, 'unique.service', ['--unit=unique','/owned/binary']) as current:
                        self.assertEqual(current, invocation)
                        with (case/'startup.lock').open('rb') as reader:
                            with self.assertRaises(BlockingIOError):
                                fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        raise OSError('disk full')
                self.assertEqual(run.call_count, 1)
            self.assertEqual(len(set(seen)), 1)
            with (case/'startup.lock').open('rb') as reader:
                fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(reader.read(), b'')

    def test_startup_commit_requires_same_invocation(self):
        for replacement, expected in [(False, b'R'), (True, b'')]:
            with self.subTest(replacement=replacement), tempfile.TemporaryDirectory() as tmp:
                case = Path(tmp)
                ids = ['a'*32, 'b'*32 if replacement else 'a'*32, 'b'*32]
                with patch.object(lifecycle, 'owned_invocation', side_effect=ids), patch.object(subprocess,'run'):
                    if replacement:
                        with self.assertRaisesRegex(OwnershipError, 'replaced'):
                            with lifecycle.starting_service(case,'test.service',[]): pass
                    else:
                        with lifecycle.starting_service(case,'test.service',[]): pass
                self.assertEqual((case/'startup.lock').read_bytes(), expected)


class PublicCaptureTests(unittest.TestCase):
    def test_arbitrary_owner_rejected_without_touching_the_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            case=Path(tmp);owner=case/'constructor-owner.json';owner.write_text('{}')
            with patch.object(linux,'Factory') as factory, self.assertRaises(InvalidState):
                linux.export_owned(owner, case/'output')
            factory.assert_not_called()
            self.assertEqual(list(case.iterdir()), [owner])

    def test_public_marker_read_under_exclusive_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            case=Path(tmp);owner=case/'constructor-owner.json'
            lock=case/'runtime.lock';lock.touch(mode=0o600)
            def inspect(path):
                self.assertEqual(path, owner)
                with lock.open() as competing:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(competing, fcntl.LOCK_EX | fcntl.LOCK_NB)
                raise InvalidState('unpublished')
            with patch.object(linux,'public_source_case',return_value=case), \
                 patch.object(linux,'published_source',side_effect=inspect), \
                 patch.object(linux,'run_worker') as worker:
                with self.assertRaisesRegex(InvalidState,'unpublished'):
                    linux.export_owned(owner,case/'output')
                worker.assert_not_called()
                self.assertEqual(list(case.iterdir()),[lock])

    def test_uncommitted_transaction_never_becomes_public_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            case=Path(tmp);owner=case/'constructor-owner.json'
            record={'case':str(case),'phase':'supervising','socket':'/tmp/semantic/server.sock',
                    'boot_id':'boot','init_pid':101,'init_start_ticks':'123','inner_namespaces':{}}
            datasets={
                owner.name:record,
                'semantic-instance.json':{'schema':1,'backend':linux.backend.BACKEND,'name':'public',
                                          'source_manifest_sha256':'a'*64},
                'semantic-activated.json':{'status':'SEMANTIC_INSTANCE_ACTIVE','instance':'public',
                                           'owner':str(owner),'socket':record['socket'],'native_checkpoint':'/checkpoint/test'},
                'semantic-transaction.json':{'schema':1,'name':'public','init_start_ticks':'123',
                                             'inner_namespaces':{},'worker_action':None,'phase':'hydrating','case':str(case),'init_pid':101,
                                             'boot_id':'boot','manifest_sha256':'a'*64,'token':None}}
            with patch.object(linux,'public_source_case',return_value=case), \
                 patch.object(linux,'trusted_metadata',side_effect=lambda path:datasets[path.name]), \
                 patch.object(linux,'Factory') as factory:
                factory.return_value.owner=record
                with self.assertRaisesRegex(InvalidState,'committed activation'):
                    linux.published_source(owner)
                factory.assert_not_called()
                datasets['semantic-transaction.json']['phase']='active'
                self.assertIs(linux.published_source(owner),factory.return_value)


if __name__ == '__main__':
    unittest.main()
