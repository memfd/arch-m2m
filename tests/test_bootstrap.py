"""Bootstrap checks use only temporary public fixtures, never recovery state."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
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
        self.assertEqual(len(pins), 12)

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
