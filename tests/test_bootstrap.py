"""Bootstrap checks use only temporary public fixtures, never recovery state."""
import hashlib
import json
import shutil
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'src/launcher'))
import bootstrap


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='arch-m2m-bootstrap-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def file(self, relative, content=b'public test bytes', mode=0o644):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(mode)
        return path

    def closure(self):
        base = self.root / 'closure'
        profiles = {}
        for name, mode in [('bin/criu', 0o755), ('lib/libtest.so.1.0', 0o644),
                           ('runtime-manifest.json', 0o600), ('run-criu', 0o755)]:
            path = self.file('closure/' + name, name.encode(), mode)
            profiles[name] = {'sha256': bootstrap.sha(path), 'bytes': path.stat().st_size,
                              'mode': mode}
        (base / 'lib/libtest.so.1').symlink_to('libtest.so.1.0')
        interpreter = self.file('interpreter')
        return base, {'files': profiles, 'symlinks': {'lib/libtest.so.1': 'libtest.so.1.0'},
                      'binary_sha256': profiles['bin/criu']['sha256'],
                      'interpreter': {'path': str(interpreter), 'sha256': bootstrap.sha(interpreter)}}

    def test_runtime_sources_remain_byte_identical(self):
        pins = bootstrap.verify_sources(ROOT / 'src', ROOT)
        self.assertEqual(len(pins), 13)

    def test_checkpoint_commands_do_not_dispatch_to_a_stale_initialized_toolkit(self):
        import entrypoint
        # Preserve terminal access during an offline toolkit upgrade. A session
        # named "save" must not be confused with the save command.
        with mock.patch.object(bootstrap, 'frontend', return_value=Path('/unused/frontend')), \
             mock.patch.object(bootstrap, 'require_current_toolkit',
                               side_effect=bootstrap.BootstrapError('stale toolkit')) as guard, \
             mock.patch.object(entrypoint.os, 'execv') as dispatch:
            for args in (['--instance', 'x', 'save', 'backup'], ['restore', 'backup', '--name', 'y'],
                         ['verify', 'backup'], ['--instance=x', 'save', 'backup']):
                with self.subTest(args=args), self.assertRaisesRegex(bootstrap.BootstrapError, 'stale'):
                    entrypoint.native(args, ROOT / 'src', ROOT)
            dispatch.assert_not_called()
            self.assertEqual(guard.call_count, 4)
            entrypoint.native(['--instance', 'x', 'attach', 'save'], ROOT / 'src', ROOT)
            dispatch.assert_called_once()

    def test_valid_closed_library_tree(self):
        base, profile = self.closure()
        self.assertEqual(bootstrap.verify_criu(base, profile)['status'], 'PINNED_CRIU_CLOSURE_MATCH')

    def test_bundle_hashes_are_not_accepted_as_authority(self):
        base, profile = self.closure()
        (base / 'bin/criu').write_bytes(b'different code')
        with self.assertRaisesRegex(bootstrap.BootstrapError, 'size/mode|hash differs'):
            bootstrap.verify_criu(base, profile)

    def test_untracked_library_rejected(self):
        base, profile = self.closure()
        (base / 'lib/untracked.so').write_bytes(b'not in trusted profile')
        with self.assertRaisesRegex(bootstrap.BootstrapError, 'membership differs'):
            bootstrap.verify_criu(base, profile)

    def test_library_alias_escape_rejected(self):
        base, profile = self.closure()
        alias = base / 'lib/libtest.so.1'
        alias.unlink()
        alias.symlink_to(self.file('outside'))
        with self.assertRaisesRegex(bootstrap.BootstrapError, 'alias differs'):
            bootstrap.verify_criu(base, profile)

    def trusted_profile(self, root, spec):
        path = root / 'profiles' / bootstrap.CRIU_PROFILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(spec, sort_keys=True))
        return path

    def test_live_verifier_uses_pinned_profile_from_code_location(self):
        from runtime import runtime_file_profile as trusted
        closure, profile = self.closure()
        # Simulate each supported placement without using the checkout verifier
        # as a hidden fallback for the independent initialized runtime.
        source_tree = self.root / 'checkout'
        library = self.root / 'installed/usr/lib/arch-m2m'
        state = self.root / 'srv/arch-m2m/native'
        for code_dir, metadata in ((source_tree / 'src', source_tree), (library, library), (state, state)):
            with self.subTest(code_dir=code_dir):
                installed = code_dir / 'runtime/runtime_file_profile.py'
                installed.parent.mkdir(parents=True)
                shutil.copy2(Path(trusted.__file__), installed)
                path = self.trusted_profile(metadata, profile)
                spec = importlib.util.spec_from_file_location('isolated_runtime_profile', installed)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                with mock.patch.object(module, 'CRIU_PROFILE_SHA256', bootstrap.sha(path)):
                    self.assertEqual(module.verify_pinned_criu(closure)['status'], 'PINNED_CRIU_CLOSURE_MATCH')
                    path.write_text(path.read_text() + ' ')
                    with self.assertRaisesRegex(module.ClosureError, 'package profile hash'):
                        module.verify_pinned_criu(closure)

    def test_semantic_live_preflight_uses_full_shipped_closure(self):
        from semantic.native import checkpoint
        from runtime import runtime_file_profile as trusted
        closure, profile = self.closure()
        state = self.root / 'semantic'
        (state / 'runtime').mkdir(parents=True)
        (state / 'OWNER').write_text('arch-m2m-semantic-state-v1\n')
        runtime = state / 'runtime/criu-runtime'
        closure.rename(runtime)
        library = self.root / 'installed-package'
        path = self.trusted_profile(library, profile)
        module = library / 'runtime/runtime_file_profile.py'
        module.parent.mkdir()
        with mock.patch.object(checkpoint, 'HOST_BASE', state), \
             mock.patch.object(trusted, '__file__', str(module)), \
             mock.patch.object(trusted, 'CRIU_PROFILE_SHA256', bootstrap.sha(path)):
            self.assertEqual(checkpoint.verify_criu(runtime), runtime)
            link = runtime / 'lib/libtest.so.1'
            link.unlink()
            with self.assertRaisesRegex(checkpoint.OwnershipError, 'membership'):
                checkpoint.verify_criu(runtime)
            link.symlink_to('libtest.so.1.0')
            extra = runtime / 'lib/extra.so'
            extra.write_bytes(b'extra')
            with self.assertRaisesRegex(checkpoint.OwnershipError, 'membership'):
                checkpoint.verify_criu(runtime)
            extra.unlink()
            manifest = runtime / 'runtime-manifest.json'
            # Even same-sized data is checked against the independent package hash.
            original = manifest.read_bytes()
            manifest.write_bytes(b'x' * len(original))
            with self.assertRaisesRegex(checkpoint.OwnershipError, 'file hash differs'):
                checkpoint.verify_criu(runtime)
            manifest.unlink()
            with self.assertRaisesRegex(checkpoint.OwnershipError, 'membership'):
                checkpoint.verify_criu(runtime)

    def test_existing_state_is_never_changed(self):
        state = self.root / 'state'
        state.mkdir()
        sentinel = self.file('state/user-data', b'keep exactly')
        with mock.patch.object(bootstrap.os, 'geteuid', return_value=0):
            with self.assertRaisesRegex(bootstrap.BootstrapError, 'already exists'):
                bootstrap.initialize(ROOT / 'src', ROOT, self.root / 'missing', state)
        self.assertEqual(sentinel.read_bytes(), b'keep exactly')

    def test_symlink_state_is_rejected(self):
        outside = self.root / 'outside'
        outside.mkdir()
        state = self.root / 'state'
        state.symlink_to(outside, target_is_directory=True)
        with mock.patch.object(bootstrap.os, 'geteuid', return_value=0):
            with self.assertRaisesRegex(bootstrap.BootstrapError, 'symlinked ancestors'):
                bootstrap.initialize(ROOT / 'src', ROOT, self.root / 'missing', state)
        self.assertEqual(list(outside.iterdir()), [])

    @unittest.skipUnless(os.geteuid() == 0, 'fresh-state root ownership test runs in Arch container/root job')
    def test_copy_failure_cleans_only_new_state(self):
        base, profile = self.closure()
        state = self.root / 'new-state'
        sentinel = self.file('keep', b'outside operation')
        with mock.patch.object(bootstrap, 'doctor', return_value={'status': 'PROFILE_MATCH', 'profile': 'test'}), \
             mock.patch.object(bootstrap, 'read_profile', return_value=profile), \
             mock.patch.object(bootstrap.shutil, 'copytree', side_effect=OSError('controlled copy failure')):
            with self.assertRaisesRegex(OSError, 'controlled copy failure'):
                bootstrap.initialize(ROOT / 'src', ROOT, base, state)
        self.assertFalse(state.exists())
        self.assertEqual(sentinel.read_bytes(), b'outside operation')

    @unittest.skipUnless(os.geteuid() == 0, 'fresh-state root ownership test runs in Arch container/root job')
    def test_fresh_initialization_is_not_a_seed_checkpoint(self):
        base, profile = self.closure()
        state = self.root / 'new-state'
        with mock.patch.object(bootstrap, 'doctor', return_value={'status': 'PROFILE_MATCH', 'profile': 'test'}), \
             mock.patch.object(bootstrap, 'read_profile', return_value=profile):
            result = bootstrap.initialize(ROOT / 'src', ROOT, base, state)
        self.assertTrue(result['seed_checkpoint_required'])
        self.assertFalse(result['automatic_restore'])
        self.assertEqual((state / 'OWNER').read_text(), bootstrap.OWNER)
        self.assertEqual(list((state / 'checkpoints').iterdir()), [])
        self.assertFalse((state / 'default-instance.json').exists())


if __name__ == '__main__':
    unittest.main()
