"""Fail-closed provider boundaries; native roundtrip is a separate owned test."""
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from semantic import linux
from semantic.codec import blob
from semantic.errors import InvalidState


class LinuxProviderTests(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0, 'host state must be root-owned')
    def test_shared_parent_creation_and_unsafe_existing_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            shared = Path(directory) / 'arch-m2m'
            root = shared / 'semantic'
            with patch.object(linux, 'HOST_ROOT', root):
                self.assertEqual(linux.initialize_state(root), root)
                self.assertEqual(shared.stat().st_mode & 0o777, 0o700)
                self.assertEqual((root / 'OWNER').read_text(), linux.STATE_MARKER)
                shared.chmod(0o777)
                with self.assertRaisesRegex(InvalidState, 'Unsafe shared'):
                    linux.initialize_state(root)

    def test_worker_owner_is_not_mutation_permission(self):
        with tempfile.TemporaryDirectory() as directory:
            case = Path(directory)
            with self.assertRaises(FileNotFoundError):
                linux.transaction_guard(case, {}, None, 'bash', 'a' * 64)
            # A published case fails even if a stale transaction file exists.
            (case / 'semantic-activated.json').write_text('{}')
            with self.assertRaises(InvalidState):
                linux.transaction_guard(case, {}, None, 'bash', 'a' * 64)

    def test_worker_ticket_is_bound_to_process_archive_phase_action(self):
        with tempfile.TemporaryDirectory() as directory:
            case = Path(directory);bundle_path = case / 'input';bundle_path.mkdir()
            (bundle_path / 'manifest.json').write_text('{}')
            bundle = types.SimpleNamespace(reader=types.SimpleNamespace(path=bundle_path))
            owner = {'boot_id': 'boot', 'init_pid': 123, 'init_start_ticks': '456', 'inner_namespaces': {'pid': 'pid:[1]'}}
            receipt = {'schema': 1, 'phase': 'hydrating', 'case': str(case), **owner,
                       'manifest_sha256': linux.sha(bundle_path / 'manifest.json'),
                       'token': 'a' * 64, 'worker_action': 'bash'}
            linux.private_json(case / 'semantic-transaction.json', receipt)
            self.assertEqual(linux.transaction_guard(case, owner, bundle, 'bash', 'a' * 64), receipt)
            for action, token in [('nano', 'a' * 64), ('bash', 'b' * 64), ('bash', None)]:
                with self.assertRaises(InvalidState):linux.transaction_guard(case, owner, bundle, action, token)
            for field, value in [('init_start_ticks', 'different'), ('phase', 'active'), ('manifest_sha256', 'f' * 64)]:
                changed = dict(receipt, **{field: value})
                linux.private_json(case / 'semantic-transaction.json', changed)
                with self.assertRaises(InvalidState):linux.transaction_guard(case, owner, bundle, 'bash', 'a' * 64)

    def test_fresh_guard_cannot_enroll_arbitrary_owned_process(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(linux, 'ProcessGuard') as guard:
            case = Path(directory);node = {'id': 'process:201', 'virtual_pid': 201, 'exe_sha256': 'a' * 64}
            with self.assertRaises(InvalidState):linux.fresh_guard(case, node)
            self.assertFalse((case / 'fresh').exists());guard.assert_not_called()
            (case / 'fresh').mkdir();(case / 'fresh/process_201').touch()
            linux.fresh_guard(case, node)
            self.assertEqual(guard.call_args.kwargs['publication_marker'], case / 'semantic-activated.json')

    def test_full_tmux_stream_tails_must_match(self):
        node = {'id': 'process:101', 'role': 'tmux'}
        left = {'objects': {}, 'grid_payload': {'path': 'left'}}
        right = {'objects': {}, 'grid_payload': {'path': 'right'}}
        first = types.SimpleNamespace(iter_grid_records=lambda: iter([{'row': 1}, {'row': 2}]))
        second = types.SimpleNamespace(iter_grid_records=lambda: iter([{'row': 1}]))
        with self.assertRaisesRegex(InvalidState, 'record 1'):
            linux.compare_application(node, left, right, first, second)
        second.iter_grid_records = lambda: iter([{'row': 1}, {'row': 2}])
        report = linux.compare_application(node, left, right, first, second)
        self.assertEqual(report['details']['grid_records'], 2)

    def test_no_target_creation_in_provider_or_transaction_constructor(self):
        with patch.object(linux, 'Factory') as factory:
            provider = linux.LinuxProvider(name='safe-name', tmux_debug='/unused/debug', criu_runtime='/unused/runtime')
            transaction = provider.transaction({}, {})
            factory.assert_not_called();self.assertIsNone(transaction.factory)
            transaction.abort();factory.assert_not_called()
        for name in ['../active', '', 'a' * 33, 'UPPER', 'valid\n']:
            with self.assertRaises(InvalidState):linux.LinuxProvider(name=name, tmux_debug='/x', criu_runtime='/y')

    def test_socket_is_logical_owned_server_endpoint(self):
        graph = {'root': 'process:101', 'processes': [{'id': 'process:101', 'descriptors': [
            {'kind': 'listener', 'path': blob(b'/tmp/semantic/server.sock')}]}]}
        self.assertEqual(linux.listener_path(graph), Path('/tmp/semantic/server.sock'))
        graph['processes'][0]['descriptors'][0]['path'] = blob(b'/tmp/tmux-0/default')
        with self.assertRaises(InvalidState):linux.listener_path(graph)

    def test_nano_startup_receipt_requires_unambiguous_actual_flags(self):
        argv = [b'/usr/bin/nano', b'-I', b'-w', b'--quotestr=x', b'document.txt']
        receipt = linux.derive_nano_receipt(argv, [b'LANG=C.UTF-8', b'TERM=screen-256color'])
        self.assertEqual(receipt['configuration']['quote_pattern'], blob(b'x'))
        self.assertEqual(receipt['locale'], 'C.UTF-8')
        for invalid in [argv[:1] + argv[2:], argv[:-2] + argv[-1:],
                        [b'nano', b'--', b'-I', b'--quotestr=x'],
                        [b'nano', b'document.txt', b'-I', b'--quotestr=x'],
                        [b'nano', b'-I', b'--quotestr=x', b'--rcfile=other', b'document.txt']]:
            with self.assertRaises(InvalidState):linux.derive_nano_receipt(invalid, [b'LANG=C.UTF-8'])
        with self.assertRaises(InvalidState):linux.derive_nano_receipt(argv, [b'LANG=C', b'LANG=C.UTF-8'])

    def test_export_lock_refuses_concurrent_terminal_client(self):
        import fcntl
        with tempfile.TemporaryDirectory() as directory:
            case = Path(directory)
            first = linux.open_runtime_lock(case)
            second = linux.open_runtime_lock(case)
            try:
                fcntl.flock(first, fcntl.LOCK_SH | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):fcntl.flock(second, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:os.close(first);os.close(second)
            (case / 'runtime.lock').unlink();(case / 'runtime.lock').symlink_to(case / 'other')
            with self.assertRaises(OSError):linux.open_runtime_lock(case)

    def test_killed_export_worker_releases_only_its_own_new_freeze(self):
        with tempfile.TemporaryDirectory() as directory:
            case = Path(directory);group = case / 'group';group.mkdir()
            (group / 'cgroup.freeze').write_text('0');(group / 'cgroup.events').write_text('frozen 0\n')
            def killed(*args, **kwargs):
                (group / 'cgroup.freeze').write_text('1')
                raise subprocess.TimeoutExpired('owned export worker', 900)
            factory = types.SimpleNamespace(case=case, assert_owned=lambda: None, run=killed)
            with patch.object(linux, 'app_group', return_value=group), patch.object(linux, 'freeze') as thaw:
                with self.assertRaises(subprocess.TimeoutExpired):linux.run_worker(factory, 'export', output=case / 'capture')
                thaw.assert_called_once_with(group, 0)

    def test_export_lease_never_thaws_an_initial_or_replaced_cgroup(self):
        with tempfile.TemporaryDirectory() as directory:
            case = Path(directory);group = case / 'group';group.mkdir()
            (group / 'cgroup.freeze').write_text('1');(group / 'cgroup.events').write_text('frozen 1\n')
            from unittest.mock import Mock
            factory = types.SimpleNamespace(case=case, assert_owned=lambda: None, run=Mock())
            with patch.object(linux, 'app_group', return_value=group), patch.object(linux, 'freeze') as thaw:
                with self.assertRaisesRegex(InvalidState, 'already frozen'):linux.run_worker(factory, 'export')
                thaw.assert_not_called();factory.run.assert_not_called()
            (group / 'cgroup.freeze').write_text('0');(group / 'cgroup.events').write_text('frozen 0\n')
            factory.run.return_value = types.SimpleNamespace(stdout='{}')
            with patch.object(linux, 'app_group', return_value=group), patch.object(linux, 'freeze') as thaw, \
                 patch.object(linux.ProcessGuard, '_identity', side_effect=[{'dev': 1, 'ino': 2}, {'dev': 1, 'ino': 3}]):
                with self.assertRaisesRegex(InvalidState, 'was replaced'):linux.run_worker(factory, 'export')
                thaw.assert_not_called()

    def transaction_fixture(self, case):
        from unittest.mock import Mock
        provider = linux.LinuxProvider(name='unit-only', tmux_debug='/unused/debug', criu_runtime='/unused/criu')
        transaction = provider.transaction({}, {})
        transaction.factory = types.SimpleNamespace(case=case, owner={'socket': '/tmp/semantic/server.sock'},
                                                    assert_owned=Mock(), stop=Mock())
        transaction.hydrated = True
        transaction.checkpoint = {'status': 'NATIVE_CHECKPOINT_ROUNDTRIP_VERIFIED', 'restored': True}
        transaction.checkpoint_path = case / 'unit-checkpoint'
        linux.private_json(case / 'semantic-transaction.json', {'phase': 'hydrating', 'token': 'unit', 'worker_action': None})
        return transaction

    def test_failed_activation_receipt_is_never_published(self):
        with tempfile.TemporaryDirectory() as directory:
            case = Path(directory);transaction = self.transaction_fixture(case)
            original = linux.private_json
            def fail_receipt(path, value):
                if path.name == 'semantic-transaction.json' and value['phase'] == 'active':
                    raise OSError('injected filesystem failure before commit')
                return original(path, value)
            with patch.object(linux, 'private_json', side_effect=fail_receipt):
                with self.assertRaises(OSError):transaction.activate()
                self.assertFalse((case / 'semantic-activated.json').exists())
                transaction.abort()
            transaction.factory.stop.assert_called_once()
            self.assertEqual(linux.read(case / 'semantic-transaction.json')['phase'], 'aborted')

    def test_exception_after_publication_does_not_stop_committed_target(self):
        with tempfile.TemporaryDirectory() as directory:
            case = Path(directory);transaction = self.transaction_fixture(case)
            original = linux.private_json
            def interrupt_after_commit(path, value):
                original(path, value)
                if path.name == 'semantic-activated.json':
                    raise InterruptedError('injected interruption after atomic publication')
            with patch.object(linux, 'private_json', side_effect=interrupt_after_commit):
                with self.assertRaises(InterruptedError):transaction.activate()
                transaction.abort()
            transaction.factory.stop.assert_not_called()
            self.assertTrue(transaction.activated)
            self.assertTrue(transaction.publication_committed())

    def test_required_dirname_is_checked_before_constructor(self):
        from semantic.adapters.tmux.memory import PROFILE_PATH
        with tempfile.TemporaryDirectory() as directory:
            debug = Path(directory) / 'tmux.debug';debug.write_bytes(b'unit-only')
            transaction = linux.LinuxProvider(name='unit-only', tmux_debug=debug, criu_runtime='/unused/criu').transaction({}, {})
            def digest(path):
                return linux.read(PROFILE_PATH)['debug_sha256'] if Path(path) == debug else linux.resources.ROLES[str(path)][1]
            with patch.object(linux.os, 'geteuid', return_value=0), patch.object(linux, 'sha', side_effect=digest), \
                 patch('semantic.native.checkpoint.verify_criu'), patch.object(linux.shutil, 'which', return_value=None), \
                 patch.object(linux, 'Factory') as factory:
                with self.assertRaisesRegex(InvalidState, 'dirname'):transaction.prepare()
                factory.assert_not_called()

    @unittest.skipUnless(os.geteuid() == 0, 'The helper ownership policy requires root')
    def test_generic_helpers_require_exact_source_and_binary_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory);folder.chmod(0o700)
            manifest = {'schema': 1, 'architecture': 'x86_64',
                        'compile_flags': ['-march=x86-64', '-mtune=generic'],
                        'sources': {name: linux.sha(Path(linux.__file__).parent / name) for name in linux.HELPER_SOURCES},
                        'binaries': {}}
            for name in linux.HELPER_BINARIES:
                path = folder / name;path.write_bytes(b'unit-test-integrity-fixture');path.chmod(0o700)
                manifest['binaries'][name] = {'sha256': linux.sha(path), 'bytes': path.stat().st_size}
            linux.private_json(folder / 'helper-manifest.json', manifest)
            self.assertEqual(linux.verify_helpers(folder), folder)
            (folder / 'bash_heap.so').write_bytes(b'changed')
            with self.assertRaises(InvalidState):linux.verify_helpers(folder)
            manifest['sources']['native/pid_factory.c'] = 'f' * 64
            linux.private_json(folder / 'helper-manifest.json', manifest)
            with self.assertRaisesRegex(InvalidState, 'source revision'):linux.verify_helpers(folder)


if __name__ == '__main__':unittest.main()
