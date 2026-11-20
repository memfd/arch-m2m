"""Source/profile invariants for the separately packaged tool."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('repository_check', ROOT / 'scripts/check_repository.py')
repository_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repository_check)


class RepositoryPolicy(unittest.TestCase):
    def test_repository_profile_and_payload_policy(self):
        report = repository_check.check(ROOT)
        self.assertEqual(report['status'], 'PASS')
        self.assertEqual(report['validated_runtime_files'], 13)
        self.assertFalse(report['live_process_operations'])

    def test_private_recovery_payload_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'pages-1.img').write_bytes(b'owned fixture, not a real checkpoint')
            with self.assertRaisesRegex(ValueError, 'payload filename'):
                repository_check.check(root)

    def test_source_symlink_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'outside-link').symlink_to('/dev/null')
            with self.assertRaisesRegex(ValueError, 'symlink needs explicit review'):
                repository_check.check(root)

    def test_future_hardware_independence_is_not_claimed(self):
        profile = json.loads((ROOT / 'profiles/arch-x86_64-20261116.json').read_text())
        self.assertFalse(profile['hardware_independent'])
        self.assertTrue(profile['requires_validated_seed_checkpoint'])
        self.assertEqual(profile['architecture'], 'x86_64')


if __name__ == '__main__':
    unittest.main()
