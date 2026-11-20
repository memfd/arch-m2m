"""Provider-protocol tests use mocked adapters/resources, not native proof."""
import copy
import gc
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from semantic import backend, registry
from semantic.errors import InvalidState, UnsupportedState, SemanticError


class FakeAdapter:
    def __init__(self, role):
        self.role = role
        self.identifier = {'tmux': 'tmux-3.8', 'bash': 'bash-5.3.20-readline-8.3.6'}[role]

    def validate(self, state):
        if state.get('adapter') != self.identifier or state.get('value') != 'public-fixture':
            raise InvalidState('Malformed mocked app state')

    def validate_links(self, node, state, graph):
        if state['id'] != node['id']:
            raise InvalidState('Wrong mocked app link')

    def stream_descriptors(self, state):
        return [state['grid_payload']] if self.role == 'tmux' else []

    def validate_stream(self, state, records):
        if list(records) != [{'row': 1}, {'row': 2}]:
            raise InvalidState('Malformed mocked grid stream')


def fake_registry(role, identifier=None):
    if role not in ['tmux', 'bash']:
        raise UnsupportedState('No mocked adapter')
    value = FakeAdapter(role)
    if identifier is not None and identifier != value.identifier:
        raise UnsupportedState('Unknown mocked adapter identity')
    return value


class Payload(dict):
    alive = 0
    peak = 0
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        Payload.alive += 1
        Payload.peak = max(Payload.peak, Payload.alive)
    def __del__(self):
        Payload.alive -= 1


class Capture:
    def __init__(self, provider):self.provider = provider
    def __enter__(self):self.provider.events.append('source-freeze');return self
    def __exit__(self, *args):self.provider.events.append('source-thaw')
    def resources(self):return self.provider.graph
    def source_metadata(self):
        return {'architecture': 'x86_64', 'kernel': 'synthetic-test',
                'cpu': {'vendor_id': 'test', 'model_name': 'public fixture', 'flags': []}}
    def export_application(self, node, writer):
        result = Payload(adapter=fake_registry(node['role']).identifier, id=node['id'], value='public-fixture')
        if node['role'] == 'tmux':
            records = [{'row': 1}, {'row': 2}] if not self.provider.bad_stream else [{'not-a-row': True}]
            result['grid_payload'] = writer.add_jsonl('tmux/grids.jsonl.gz', iter(records))
        if self.provider.orphan:
            writer.add_json('unclaimed-' + node['role'] + '.json', {'unregistered': 'data'})
        return result
    def assert_consistent(self):
        self.provider.events.append('source-consistent')
        if self.provider.bad_capture:raise RuntimeError('Source changed')


class Transaction:
    def __init__(self, provider):self.provider = provider
    def prepare(self):self.provider.events.append('prepare')
    def hydrate(self, bundle):
        self.provider.events.append('hydrate')
        if self.provider.failure == 'hydrate':raise RuntimeError('Controlled fresh-target error')
        for identifier in bundle.applications:bundle.read_application(identifier)
    def verify_application(self, node, state, bundle):
        self.provider.events.append('verify-' + node['id'])
        if self.provider.failure == 'app':return True
        return {'status': 'APPLICATION_VERIFIED', 'application': node['id']}
    def verify_resources(self):
        self.provider.events.append('verify-resources')
        return {'status': 'RESOURCES_VERIFIED'}
    def native_checkpoint_proof(self):
        self.provider.events.append('native-checkpoint-proof')
        if self.provider.failure == 'checkpoint':return {'status': 'NATIVE_CHECKPOINT_ROUNDTRIP_VERIFIED', 'restored': False}
        return {'status': 'NATIVE_CHECKPOINT_ROUNDTRIP_VERIFIED', 'restored': True}
    def activate(self):
        self.provider.events.append('activate')
        if self.provider.failure == 'activate':raise RuntimeError('Controlled activation failure')
        return {'status': 'SEMANTIC_INSTANCE_ACTIVE', 'instance': 'public-test-instance'}
    def abort(self):
        self.provider.events.append('abort-fresh')
        if self.provider.failure == 'cleanup':raise RuntimeError('Controlled cleanup failure')


class Provider:
    def __init__(self):
        self.events = [];self.bad_stream = False;self.bad_capture = False;self.orphan = False;self.failure = None
        self.graph = {'schema': 2, 'root': 'process:101', 'processes': [
            {'id': 'process:101', 'role': 'tmux', 'parent': None, 'seccomp_mode': 0},
            {'id': 'process:201', 'role': 'bash', 'parent': 'process:101', 'seccomp_mode': 0}], 'ptys': [], 'files': []}
    def capture(self):return Capture(self)
    def transaction(self, resources, manifest):
        self.events.append('transaction-created')
        return Transaction(self)


class SemanticBackend(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='semantic-backend-test-')
        self.addCleanup(temporary.cleanup);self.root = Path(temporary.name)
        self.registry = mock.patch.object(backend.registry, 'get_adapter', side_effect=fake_registry)
        self.resources = mock.patch.object(backend.resources, 'validate_graph', side_effect=lambda value, **kwargs: value)
        self.registry.start();self.resources.start()
        self.addCleanup(self.registry.stop);self.addCleanup(self.resources.stop)

    def export(self):
        provider = Provider();path = self.root / 'bundle'
        backend.export_bundle(provider, path)
        return provider, path

    def test_complete_lifecycle_and_native_proof_before_activation(self):
        provider, path = self.export();provider.events.clear()
        result = backend.restore_bundle(provider, path)
        self.assertEqual(result['status'], 'SEMANTIC_RESTORE_VERIFIED_AND_ACTIVE')
        self.assertEqual(provider.events, ['transaction-created', 'prepare', 'hydrate',
                                           'verify-process:101', 'verify-process:201', 'verify-resources',
                                           'native-checkpoint-proof', 'activate'])

    def test_capture_failure_thaws_and_publishes_no_manifest(self):
        provider = Provider();provider.bad_capture = True
        with self.assertRaisesRegex(RuntimeError, 'Source changed'):
            backend.export_bundle(provider, self.root / 'bad')
        self.assertEqual(provider.events[-1], 'source-thaw')
        self.assertFalse((self.root / 'bad/manifest.json').exists())

    def test_bad_stream_and_unclaimed_sections_never_publish(self):
        for mode in ['bad_stream', 'orphan']:
            provider = Provider();setattr(provider, mode, True)
            with self.subTest(mode=mode), self.assertRaises(InvalidState):
                backend.export_bundle(provider, self.root / mode)
            self.assertIn('source-thaw', provider.events)
            self.assertFalse((self.root / mode / 'manifest.json').exists())

    def test_corruption_refused_before_target_transaction(self):
        provider, path = self.export();provider.events.clear()
        app = next((path / 'applications').glob('*.json'));app.write_bytes(app.read_bytes() + b' ')
        with self.assertRaises(InvalidState):backend.restore_bundle(provider, path)
        self.assertNotIn('transaction-created', provider.events)

    def test_unknown_adapter_refused_before_target_transaction(self):
        provider, path = self.export();provider.events.clear()
        manifest = json.loads((path / 'manifest.json').read_text())
        manifest['applications'][0]['adapter'] = 'arbitrary.module:call'
        (path / 'manifest.json').write_text(json.dumps(manifest))
        with self.assertRaises(UnsupportedState):backend.restore_bundle(provider, path)
        self.assertNotIn('transaction-created', provider.events)

    def test_boolean_or_failed_proof_aborts_without_activation(self):
        for failure in ['app', 'checkpoint']:
            provider, path = self.export();provider.events.clear();provider.failure = failure
            with self.subTest(failure=failure), self.assertRaises(InvalidState):backend.restore_bundle(provider, path)
            self.assertEqual(provider.events[-1], 'abort-fresh')
            self.assertNotIn('activate', provider.events)
            # Each subcase uses a distinct immutable destination.
            for item in path.rglob('*'):
                if item.is_file():item.unlink()
            for item in sorted(path.rglob('*'), reverse=True):
                if item.is_dir():item.rmdir()
            path.rmdir()

    def test_hydration_or_activation_failure_aborts_fresh_only(self):
        provider, path = self.export()
        for failure in ['hydrate', 'activate']:
            provider.events.clear();provider.failure = failure
            with self.subTest(failure=failure), self.assertRaises(RuntimeError):backend.restore_bundle(provider, path)
            self.assertEqual(provider.events[-1], 'abort-fresh')

    def test_export_does_not_retain_all_application_payloads(self):
        gc.collect();Payload.peak = Payload.alive
        self.export();gc.collect()
        self.assertEqual(Payload.peak, 1)
        self.assertEqual(Payload.alive, 0)


class ClosedRegistry(unittest.TestCase):
    def test_archive_cannot_select_an_arbitrary_python_module(self):
        with self.assertRaises(UnsupportedState):registry.get_adapter('bash', 'os.system')
        with self.assertRaises(UnsupportedState):registry.get_adapter('vim')
        self.assertEqual(registry.get_adapter('bash').identifier, 'bash-5.3.20-readline-8.3.6')


if __name__ == '__main__':unittest.main()
