"""Exercise actual destination modes, collision semantics and persistence ordering."""
import os
from pathlib import Path
import stat
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from semantic import publication
from semantic.errors import SemanticError


class PublicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.source = self.base / 'source'
        (self.source / 'data').mkdir(parents=True)
        (self.source / 'data/sections').write_bytes(b'synthetic history\x00\xff')
        self.output = self.base / 'archives/published'

    def test_private_from_first_write_and_durable_before_commit(self):
        events = []
        real_fsync = os.fsync
        def observe_fsync(fd):
            path = Path(os.readlink(f'/proc/self/fd/{fd}'))
            events.append(path)
            if path.is_file():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                for parent in path.parents:
                    if parent == self.output.parent:break
                    self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)
            real_fsync(fd)
        def verify(pending):
            self.assertFalse(self.output.exists())
            self.assertEqual((pending / 'data/sections').read_bytes(), (self.source / 'data/sections').read_bytes())
            self.assertIn(pending / 'data/sections', events)
            self.assertIn(pending / 'data', events)
            self.assertIn(pending, events)
            return 'verified'
        real_copy = publication.shutil.copyfileobj
        def check_before_copy(source, output):
            path = Path(os.readlink(f'/proc/self/fd/{output.fileno()}'))
            self.assertFalse(self.output.exists())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            return real_copy(source, output)

        previous = os.umask(0)
        try:
            with (patch.object(publication.os, 'fsync', side_effect=observe_fsync),
                  patch.object(publication.shutil, 'copyfileobj', side_effect=check_before_copy)):
                self.assertEqual(publication.publish_bundle(self.source, self.output, verify), 'verified')
        finally:
            os.umask(previous)
        self.assertEqual(events[-1], self.output.parent)
        self.assertEqual(list(self.output.parent.iterdir()), [self.output])

    def test_copy_failure_leaves_no_final_name_and_allows_retry(self):
        def disk_full(_src, stream):
            stream.write(b'partial')
            raise OSError('injected disk full')
        with patch.object(publication.shutil, 'copyfileobj', side_effect=disk_full):
            with self.assertRaisesRegex(OSError, 'disk full'):
                publication.publish_bundle(self.source, self.output, lambda path: None)
        self.assertEqual(list(self.output.parent.iterdir()), [])
        publication.publish_bundle(self.source, self.output, lambda path: None)
        self.assertTrue((self.output / 'data/sections').is_file())

    def test_racing_empty_directory_is_preserved(self):
        def verify(_pending):
            self.output.mkdir()
        with self.assertRaises(FileExistsError):
            publication.publish_bundle(self.source, self.output, verify)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(list(self.output.parent.iterdir()), [self.output])

    def test_public_capture_cleans_its_own_staging_after_worker_error(self):
        from semantic import linux
        owner = self.base / 'constructor-owner.json'
        owner.touch()
        factory = types.SimpleNamespace(case=self.base, assert_owned=lambda: None)
        def fail_worker(factory, action, output):
            output.mkdir(mode=0o700)
            (output / 'partial').write_text('synthetic pending section')
            raise OSError('injected source worker failure')
        with (patch.object(linux, 'public_source_case', return_value=self.base),
              patch.object(linux, 'published_source', return_value=factory),
              patch.object(linux, 'open_runtime_lock',
                           side_effect=lambda case, create: os.open(case / 'test.lock', os.O_RDWR | os.O_CREAT, 0o600)),
              patch.object(linux, 'run_worker', side_effect=fail_worker)):
            with self.assertRaisesRegex(OSError, 'source worker failure'):
                linux.export_owned(owner, self.output)
        self.assertEqual(list(self.base.glob('export-*')), [])
        self.assertFalse(self.output.exists())

    def test_writable_parent_without_sticky_bit_cannot_replace_the_staging_directory(self):
        self.output.parent.mkdir()
        self.output.parent.chmod(0o777)
        with self.assertRaisesRegex(SemanticError, 'ancestry'):
            publication.publish_bundle(self.source, self.output, lambda path: None)
        self.assertEqual(list(self.output.parent.iterdir()), [])
        self.output.parent.chmod(0o1777)
        publication.publish_bundle(self.source, self.output, lambda path: None)
        self.assertTrue(self.output.is_dir())

    def test_error_after_rename_retains_committed_bundle(self):
        self.output.parent.mkdir()
        original = publication.sync_directory
        def fail_after_commit(path):
            if path == self.output.parent: raise OSError('injected sync failure')
            original(path)
        with patch.object(publication, 'sync_directory', side_effect=fail_after_commit):
            with self.assertRaisesRegex(SemanticError, 'published.*durability is unconfirmed'):
                publication.publish_bundle(self.source, self.output, lambda path: None)
        self.assertEqual((self.output / 'data/sections').read_bytes(), (self.source / 'data/sections').read_bytes())
