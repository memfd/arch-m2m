"""Version1 semantic bundle orchestration with explicit provider transactions.

This module implements the data and transaction lifecycle. It deliberately does
not impersonate a Linux native provider or fabricate a checkpoint proof.
"""
from pathlib import Path
import copy
import os
import stat

from .archive import FORMAT, ArchiveReader, ArchiveWriter, file_hash
from .codec import logical_id, require
from .errors import InvalidState, SemanticError
from . import registry, resources

BACKEND = 'native-semantic-v1'
COVERAGE = {'complete_application_tree': True, 'source_machine_state_reused': False,
            'source_commands_replayed': False, 'native_target_required': True}
MANIFEST_FIELDS = {'format', 'version', 'files', 'backend', 'resources', 'applications', 'source', 'coverage'}


def source_metadata(value):
    require(isinstance(value, dict) and set(value) <= {'architecture', 'kernel', 'cpu', 'packages', 'capture_unix_ns'}
            and {'architecture', 'kernel', 'cpu'} <= set(value), 'Source provenance fields differ')
    require(value['architecture'] == 'x86_64' and isinstance(value['kernel'], str)
            and 0 < len(value['kernel']) <= 256 and '\0' not in value['kernel'], 'Unsupported source platform')
    cpu = value['cpu']
    require(isinstance(cpu, dict) and set(cpu) == {'vendor_id', 'model_name', 'flags'}, 'CPU description fields differ')
    for name in ['vendor_id', 'model_name']:
        require(isinstance(cpu[name], str) and 0 < len(cpu[name]) <= 512 and '\0' not in cpu[name], 'Invalid CPU description')
    require(isinstance(cpu['flags'], list) and len(cpu['flags']) <= 1024
            and all(isinstance(flag, str) and 0 < len(flag) <= 64 and '\0' not in flag for flag in cpu['flags']),
            'Invalid CPU feature description')
    if 'packages' in value:
        require(isinstance(value['packages'], dict) and len(value['packages']) <= 256
                and all(isinstance(k, str) and isinstance(v, str) and len(k) <= 128 and len(v) <= 256
                        and '\0' not in k + v for k, v in value['packages'].items()), 'Invalid package provenance')
    if 'capture_unix_ns' in value:
        require(type(value['capture_unix_ns']) is int and 0 <= value['capture_unix_ns'] < 1 << 63, 'Invalid capture timestamp')
    return value


def descriptor(reader, value, expected_format):
    require(isinstance(value, dict) and value.get('path') in reader.files
            and value == reader.files[value['path']] and value['format'] == expected_format,
            'Application/resource section descriptor differs from inventory')
    return value['path']


class Bundle:
    """Verified application index with bounded lazy state/stream reads."""
    def __init__(self, path, *, allow_unattested=False):
        self._load(ArchiveReader(path), allow_unattested=allow_unattested)

    def _load(self, reader, *, allow_unattested=False):
        self.reader = reader
        self.manifest = self.reader.manifest
        require(set(self.manifest) == MANIFEST_FIELDS and self.manifest['backend'] == BACKEND
                and self.manifest['coverage'] == COVERAGE, 'Unsupported semantic manifest contract')
        source_metadata(self.manifest['source'])
        graph = self.reader.read_json(descriptor(self.reader, self.manifest['resources'], 'json'))
        self.resources = resources.validate_graph(graph, allow_unattested=allow_unattested)
        self.nodes = {node['id']: node for node in self.resources['processes']}
        rows = self.manifest['applications']
        require(isinstance(rows, list) and len(rows) == len(self.nodes), 'Application coverage count differs')
        self.applications = {}
        used = {self.manifest['resources']['path']}
        for row in rows:
            require(isinstance(row, dict) and set(row) == {'id', 'role', 'adapter', 'state'},
                    'Unknown application manifest field')
            logical_id(row['id'])
            require(row['id'] in self.nodes and row['id'] not in self.applications
                    and row['role'] == self.nodes[row['id']]['role'], 'Duplicate/mismatched application resource link')
            registry.get_adapter(row['role'], row['adapter'])
            path = descriptor(self.reader, row['state'], 'json')
            require(path not in used, 'Several applications claim the same state section')
            used.add(path);self.applications[row['id']] = row
        require(set(self.applications) == set(self.nodes), 'Resource graph is not completely covered')
        self._used = used
        self.verified = False

    def read_application(self, identifier):
        identifier = identifier['id'] if isinstance(identifier, dict) else identifier
        require(identifier in self.applications, 'Unknown application identifier')
        row = self.applications[identifier]
        state = self.reader.read_json(row['state']['path'])
        adapter = registry.get_adapter(row['role'], row['adapter'])
        adapter.validate(state)
        adapter.validate_links(self.nodes[identifier], state, self.resources)
        return state

    def iter_grid_records(self):
        identifier = self.resources['root']
        state = self.read_application(identifier)
        adapter = registry.get_adapter('tmux', self.applications[identifier]['adapter'])
        streams = adapter.stream_descriptors(state)
        require(len(streams) == 1, 'Tmux adapter requires exactly one grid stream')
        name = descriptor(self.reader, streams[0], 'jsonl+gzip')
        from .adapters.tmux import validate_rows
        yield from validate_rows(state, self.reader.iter_jsonl(name))

    def verify(self):
        # No target is created here. Read one app at a time, then discard it;
        # never accumulate all45Bash graphs or all tmux cells in one JSON value.
        used = set(self._used);count = 0
        for identifier, row in self.applications.items():
            state = self.read_application(identifier)
            adapter = registry.get_adapter(row['role'], row['adapter'])
            for stream in adapter.stream_descriptors(state):
                name = descriptor(self.reader, stream, 'jsonl+gzip')
                require(name not in used, 'Duplicate/shared unregistered stream section')
                used.add(name)
                adapter.validate_stream(state, self.reader.iter_jsonl(name))
            count += 1
            del state
        require(used == set(self.reader.files), 'Bundle contains unclaimed sections')
        self.verified = True
        return {'status': 'SEMANTIC_BUNDLE_VERIFIED', 'applications': count,
                'sections': len(used), 'native_restore_tested': False,
                'resource_schema': self.resources['schema'],
                'source_seccomp_evidence': ('unrecorded' if self.resources['schema'] == 1
                                            else 'recorded-disabled')}


class _PendingReader(ArchiveReader):
    """Validate an owned writer inventory before publishing its manifest."""
    def __init__(self, writer, description):
        self.path = writer.path
        self.files = copy.deepcopy(writer.files)
        self.manifest = {'format': FORMAT, 'version': 1,
                         'files': self.files, **description}
        actual = set()
        for directory, dirs, names in os.walk(self.path, followlinks=False):
            for name in dirs + names:
                path = Path(directory) / name
                require(not path.is_symlink(), 'Unexpected symlink in pending bundle')
                if not path.is_dir():
                    require(stat.S_ISREG(path.stat().st_mode), 'Nonregular pending bundle entry')
                    actual.add(str(path.relative_to(self.path)))
        require(actual == set(self.files), 'Pending bundle contains unclaimed files')
        for name, item in self.files.items():
            path = self._file(name)
            if item['format'] == 'jsonl+gzip':
                require(path.stat().st_size == item['stored_bytes'] and file_hash(path) == item['stored_sha256'],
                        'Pending compressed section differs')


def verify_bundle(path, *, allow_unattested=False):
    return Bundle(path, allow_unattested=allow_unattested).verify()


def export_bundle(provider, path):
    """Provider.capture() owns the freeze and always releases it on exit.

    The capture context implements resources(), source_metadata(),
    export_application(node, writer), and assert_consistent(). Only after every
    adapter and cross-resource link is validated may the manifest be published.
    """
    description = None
    writer = None
    with provider.capture() as capture:
        graph = resources.validate_graph(capture.resources())
        provenance = source_metadata(capture.source_metadata())
        for node in graph['processes']:registry.get_adapter(node['role'])
        writer = ArchiveWriter(path)
        graph_descriptor = writer.add_json('resources.json', graph)
        applications = []
        for index, node in enumerate(graph['processes']):
            adapter = registry.get_adapter(node['role'])
            state = capture.export_application(node, writer)
            adapter.validate(state);adapter.validate_links(node, state, graph)
            # A provider may stream grids directly to this writer. Verify every
            # descriptor belongs to the same immutable inventory before finish.
            for stream in adapter.stream_descriptors(state):
                require(stream.get('path') in writer.files and stream == writer.files[stream['path']],
                        'Exporter returned a foreign grid stream descriptor')
            state_descriptor = writer.add_json(f'applications/{index:04d}-{node["role"]}.json', state)
            applications.append({'id': node['id'], 'role': node['role'],
                                 'adapter': adapter.identifier, 'state': state_descriptor})
            del state
        consistency = capture.assert_consistent()
        require(consistency is None, 'Capture consistency assertions must raise on failure, not return a status')
        description = {'backend': BACKEND, 'resources': graph_descriptor,
                       'applications': applications, 'source': provenance, 'coverage': dict(COVERAGE)}
    # Source release is complete before potentially slow disk re-verification.
    # No manifest exists until all application and streamed-row checks pass.
    require(writer is not None and description is not None, 'Source capture did not complete')
    reader = _PendingReader(writer, description)
    pending = Bundle.__new__(Bundle)
    pending._load(reader)
    report = pending.verify()
    require(writer.files == reader.files, 'Pending writer inventory changed after capture')
    manifest = writer.finish(description)
    return {'status': 'SEMANTIC_BUNDLE_EXPORTED', 'path': str(Path(path).absolute()),
            'applications': len(manifest['applications']), 'verification': report,
            'source_machine_state_reused': False}


def proof(value, expected, **fields):
    require(isinstance(value, dict) and value.get('status') == expected,
            'Native provider did not return required proof: ' + expected)
    require(all(value.get(name) == expected_value for name, expected_value in fields.items()),
            'Native provider proof refers to another operation')
    return value


def restore_bundle(provider, path):
    """Full validation precedes creation; a provider owns only a fresh target.

    transaction(resources, manifest) must be side-effect-free until prepare().
    hydrate(bundle) orders the coupled native steps (Bash/Nano/tmux) itself.
    No activation occurs until app/resource checks AND a real native CRIU
    checkpoint/independent restore proof succeed. abort() must never stop an
    existing instance and must tolerate partial prepare/hydrate.
    """
    bundle = Bundle(path)
    validation = bundle.verify()
    transaction = provider.transaction(bundle.resources, bundle.manifest)
    application_reports = []
    try:
        transaction.prepare()
        transaction.hydrate(bundle)
        for identifier in bundle.applications:
            node = bundle.nodes[identifier]
            state = bundle.read_application(identifier)
            application_reports.append(proof(transaction.verify_application(node, state, bundle),
                                             'APPLICATION_VERIFIED', application=identifier))
            del state
        resource_report = proof(transaction.verify_resources(), 'RESOURCES_VERIFIED')
        checkpoint_report = proof(transaction.native_checkpoint_proof(),
                                  'NATIVE_CHECKPOINT_ROUNDTRIP_VERIFIED', restored=True)
        activation = proof(transaction.activate(), 'SEMANTIC_INSTANCE_ACTIVE')
        require(isinstance(activation.get('instance'), str) and activation['instance'],
                'Native provider did not identify the activated instance')
        return {'status': 'SEMANTIC_RESTORE_VERIFIED_AND_ACTIVE', 'instance': activation['instance'],
                'container': validation, 'applications': application_reports,
                'resources': resource_report, 'native_checkpoint': checkpoint_report,
                'activation': activation, 'source_machine_state_reused': False}
    except BaseException as error:
        try:
            transaction.abort()
        except BaseException as cleanup_error:
            failure = SemanticError('Semantic restore failed and fresh-target abort also failed; inspect provider evidence')
            failure.original_error = error;failure.cleanup_error = cleanup_error
            raise failure from cleanup_error
        raise
