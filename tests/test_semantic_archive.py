"""Public generated data only: archive corruption, bounds and byte fidelity."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from semantic.archive import ArchiveReader, ArchiveWriter
from semantic.codec import blob, dumps, loads, unblob, validate_references
from semantic.errors import InvalidState


class SemanticArchiveTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix='semantic-format-')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def bundle(self):
        path = self.root / 'bundle'
        writer = ArchiveWriter(path)
        writer.add_json('apps/value.json', {'bytes': blob(b'\0\xff\nnot a command')})
        writer.add_jsonl('grids/rows.jsonl.gz', ({'row': n, 'data': blob(bytes([n]))} for n in range(8)))
        writer.finish({'purpose': 'public-format-fixture'})
        return writer, path

    def test_arbitrary_bytes_are_not_decoded_as_text(self):
        raw = bytes(range(256))
        self.assertEqual(unblob(loads(dumps(blob(raw)))), raw)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(InvalidState):
            loads(b'{"version":1,"version":2}')

    def test_byte_blob_hash_and_length_are_enforced(self):
        value = blob(b'fixture')
        value['bytes'] += 1
        with self.assertRaises(InvalidState):
            unblob(value)

    def test_graph_aliases_and_cycles_are_allowed_but_dangling_refs_fail(self):
        graph = {'node:0': {'next': {'ref': 'node:1'}}, 'node:1': {'next': {'ref': 'node:0'}}}
        validate_references(graph, {'root': {'ref': 'node:0'}})
        with self.assertRaises(InvalidState):
            validate_references(graph, {'root': {'ref': 'node:2'}})

    def test_complete_bundle_streams_and_verifies(self):
        _, path = self.bundle()
        reader = ArchiveReader(path)
        self.assertEqual(reader.verify_all()['status'], 'SEMANTIC_CONTAINER_VERIFIED')
        self.assertEqual(len(list(reader.iter_jsonl('grids/rows.jsonl.gz'))), 8)
        self.assertFalse(reader.verify_all()['application_semantics_verified'])

    def test_parent_traversal_is_rejected_before_file_creation(self):
        writer = ArchiveWriter(self.root / 'bundle')
        with self.assertRaises(InvalidState):
            writer.add_json('../escaped.json', {})
        self.assertFalse((self.root / 'escaped.json').exists())

    def test_finalized_writer_is_immutable(self):
        writer, _ = self.bundle()
        with self.assertRaises(InvalidState):
            writer.add_json('later.json', {})

    def test_unlisted_files_are_rejected(self):
        _, path = self.bundle()
        (path / 'extra').write_bytes(b'unclaimed')
        with self.assertRaises(InvalidState):
            ArchiveReader(path)

    def test_source_symlink_cannot_escape_bundle(self):
        _, path = self.bundle()
        member = path / 'apps/value.json'
        content = member.read_bytes()
        member.unlink()
        outside = self.root / 'outside'
        outside.write_bytes(content)
        member.symlink_to(outside)
        with self.assertRaises(InvalidState):
            ArchiveReader(path)

    def test_compressed_member_hash_is_enforced(self):
        _, path = self.bundle()
        member = path / 'grids/rows.jsonl.gz'
        raw = bytearray(member.read_bytes())
        raw[-1] ^= 1
        member.write_bytes(raw)
        with self.assertRaises(InvalidState):
            ArchiveReader(path)

    def test_decompression_cannot_exceed_declared_size(self):
        _, path = self.bundle()
        manifest = path / 'manifest.json'
        value = loads(manifest.read_bytes())
        value['files']['grids/rows.jsonl.gz']['bytes'] = 1
        manifest.write_bytes(dumps(value))
        reader = ArchiveReader(path)
        with self.assertRaises(InvalidState):
            list(reader.iter_jsonl('grids/rows.jsonl.gz'))

    def test_hardlinked_sections_are_rejected(self):
        _, path = self.bundle()
        os.link(path / 'apps/value.json', self.root / 'other-link')
        with self.assertRaises(InvalidState):
            ArchiveReader(path)


if __name__ == '__main__':
    unittest.main()
