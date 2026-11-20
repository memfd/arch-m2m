"""Manual integration refuses a working machine before invoking any command."""
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('synthetic_roundtrip', ROOT / 'tests/integration/run_synthetic_roundtrip.py')
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)


class IntegrationGuards(unittest.TestCase):
    def test_existing_operational_state_is_never_reused(self):
        with tempfile.TemporaryDirectory() as temporary:
            existing = Path(temporary) / 'state'
            existing.mkdir()
            marker = {'schema': 1, 'purpose': 'arch-m2m-synthetic-ci', 'disposable': True}
            with mock.patch.object(harness, 'STATE', existing), \
                    mock.patch.object(harness.os, 'geteuid', return_value=0), \
                    mock.patch.object(harness, 'trusted_json', return_value=marker), \
                    mock.patch.object(harness.os, 'readlink') as readlink, \
                    mock.patch.object(harness, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'Operational state already exists'):
                    harness.fixture_preflight(Path('/unused/fixture.json'))
            readlink.assert_not_called()
            run.assert_not_called()

    def test_disposable_marker_cannot_be_omitted(self):
        with mock.patch.object(harness.os, 'geteuid', return_value=0), \
                mock.patch.object(harness, 'trusted_json', return_value={'schema': 1}), \
                mock.patch.object(harness, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'Disposable VM marker differs'):
                harness.fixture_preflight(Path('/unused/fixture.json'))
        run.assert_not_called()

    def test_symlinked_fixture_control_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'fixture.json'
            target.write_text('{}')
            link = Path(temporary) / 'link.json'
            link.symlink_to(target)
            with self.assertRaisesRegex(RuntimeError, 'no symlink components'):
                harness.trusted_json(link)

    def test_replaceable_fixture_control_ancestor_is_rejected(self):
        path = Path('/var/lib/ci-fixture/fixture.json')
        untrusted_parent = path.parent

        def inspect(parent_uid, parent_mode):
            def metadata(candidate, **_kwargs):
                if candidate == path:
                    return types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)
                if candidate == untrusted_parent:
                    return types.SimpleNamespace(st_uid=parent_uid, st_mode=stat.S_IFDIR | parent_mode)
                return types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
            with mock.patch.object(Path, 'resolve', lambda candidate, **_kwargs: candidate), \
                    mock.patch.object(Path, 'stat', metadata), \
                    mock.patch.object(Path, 'read_text', return_value='{}') as read:
                if parent_uid == 0 and not parent_mode & 0o022:
                    self.assertEqual(harness.trusted_json(path), {})
                    read.assert_called_once()
                else:
                    with self.assertRaisesRegex(RuntimeError, 'control ancestors must be root-owned'):
                        harness.trusted_json(path)
                    read.assert_not_called()

        for uid, mode in [(0, 0o755), (1000, 0o755), (0, 0o775), (0, 0o777)]:
            with self.subTest(uid=uid, mode=oct(mode)):
                inspect(uid, mode)

    def test_seed_staging_preserves_filesystem_metadata_and_hardlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree = root/'fixtures/checkpoints/sample/filesystem/fs/tmp'
            tree.mkdir(parents=True)
            file = tree/'first';file.write_bytes(b'synthetic fixture')
            os.link(file, tree/'second')
            uid = 65534 if os.geteuid() == 0 else os.getuid()
            gid = 65534 if os.geteuid() == 0 else os.getgid()
            os.chown(file, uid, gid)
            (root/'state/checkpoints').mkdir(parents=True)
            with mock.patch.object(harness, 'STATE', root/'state'):
                harness.stage_checkpoints(root/'fixtures', ['sample'])
            copy = root/'state/checkpoints/sample/filesystem/fs/tmp'
            self.assertEqual(((copy/'first').stat().st_uid,(copy/'first').stat().st_gid), (uid,gid))
            self.assertTrue((copy/'first').samefile(copy/'second'))
            self.assertFalse(file.samefile(copy/'first'))

    def test_privileged_workflow_is_manual_and_ref_restricted(self):
        workflow = (ROOT / '.github/workflows/synthetic-criu.yml').read_text()
        self.assertIn('workflow_dispatch:', workflow)
        self.assertNotIn('test -f /var/lib/arch-m2m-ci/fixture/fixture.json', workflow)
        self.assertNotIn('pull_request:', workflow)
        self.assertNotIn('pull_request_target:', workflow)
        self.assertNotIn('push:', workflow)
        self.assertIn('github.event.repository.default_branch', workflow)
        self.assertIn('environment: criu-integration', workflow)
        self.assertIn('arch-m2m-ephemeral', workflow)
        self.assertNotIn('uses: actions/upload-artifact', workflow)


if __name__ == '__main__':
    unittest.main()
