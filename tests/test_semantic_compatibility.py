"""Resource evidence from old archives remains inspectable but cannot authorize restore."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_semantic_backend import Provider, fake_registry
from test_semantic_resources import fixture
from semantic import backend, cli
from semantic.codec import dumps
from semantic.errors import InvalidState


class LegacySeccompEvidence(unittest.TestCase):
    def test_legacy_resource_graph_is_read_only_and_never_enrolls_a_target(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
                backend.registry, 'get_adapter', side_effect=fake_registry):
            source = Provider()
            source.graph = fixture()
            bundle = Path(directory) / 'bundle'
            backend.export_bundle(source, bundle)
            current = backend.verify_bundle(bundle)
            self.assertEqual(current['source_seccomp_evidence'], 'recorded-disabled')

            # Reconstruct the on-disk schema produced by 0.3.0, with complete
            # original application sections but no per-process seccomp field.
            resource_file = bundle / 'resources.json'
            graph = json.loads(resource_file.read_bytes())
            graph['schema'] = 1
            for node in graph['processes']:
                del node['seccomp_mode']
            raw = dumps(graph)
            resource_file.write_bytes(raw)
            manifest_path = bundle / 'manifest.json'
            manifest = json.loads(manifest_path.read_bytes())
            for descriptor in (manifest['resources'], manifest['files']['resources.json']):
                descriptor.update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
            manifest_path.write_bytes(dumps(manifest))

            for action in ('verify', 'inspect'):
                with contextlib.redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(cli.main([action, str(bundle)]), 0)
                report = json.loads(stdout.getvalue())
                self.assertEqual(report['resource_schema'], 1)
                self.assertEqual(report['source_seccomp_evidence'], 'unrecorded')
            target = mock.Mock()
            with self.assertRaisesRegex(InvalidState, '(?i)seccomp'):
                backend.restore_bundle(target, bundle)
            target.transaction.assert_not_called()
