"""Closed registry of qualified adapters; archives never name Python modules."""
from dataclasses import dataclass
import posixpath
from types import MappingProxyType

from .codec import unblob, require
from .errors import UnsupportedState, InvalidState


@dataclass(frozen=True)
class Adapter:
    role: str
    identifier: str

    def validate(self, state):
        require(isinstance(state, dict) and state.get('adapter') == self.identifier,
                'Application adapter declaration differs')
        if self.role == 'bash':
            from .adapters.bash import validate_state
            return validate_state(state)
        if self.role == 'nano':
            from .adapters.nano import validate
            return validate(state)
        if self.role == 'tmux':
            from .adapters.tmux import validate
            return validate(state)
        raise UnsupportedState('Unregistered semantic adapter role')

    def stream_descriptors(self, state):
        if self.role == 'tmux':
            require('grid_payload' in state, 'Tmux state has no streamed grid payload')
            return [state['grid_payload']]
        return []

    def validate_stream(self, state, records):
        require(self.role == 'tmux', 'This adapter has no registered stream format')
        from .adapters.tmux import validate_rows
        for _ in validate_rows(state, records):
            pass

    def validate_links(self, node, state, graph):
        nodes = {item['id']: item for item in graph['processes']}
        children = [item for item in graph['processes'] if item['parent'] == node['id']]
        files = {unblob(item['path'], 4096): item for item in graph.get('files', [])}
        if self.role == 'tmux':
            require(node['id'] == graph['root'], 'Tmux state is not attached to the resource root')
            panes = [state['objects'][reference] for reference in state['panes']]
            references = [pane['process'] for pane in panes]
            require(len(references) == len(set(references)), 'Several panes claim the same shell process')
            require(set(references) == {item['id'] for item in children if item['role'] == 'bash'}
                    and len(children) == len(references), 'Tmux panes do not cover its complete direct Bash children')
            for pane in panes:
                require(pane['process'] in nodes and nodes[pane['process']]['role'] == 'bash'
                        and pane['pty'] == nodes[pane['process']]['pty'], 'Pane process/PTY resource link differs')
        elif self.role == 'bash':
            require(state['logical_id'] == node['id'], 'Bash section belongs to another logical process')
            require(nodes[node['parent']]['role'] == 'tmux', 'Nested Bash continuation needs another adapter')
            if children:
                require(len(children) == 1 and children[0]['role'] == 'nano'
                        and state['mode'] == 'foreground-child'
                        and state['foreground_job']['child_pid'] == children[0]['virtual_pid'],
                        'Bash foreground job and resource child differ')
            else:
                require(state['mode'] == 'prompt', 'Bash waiting state has no resource child')
            require(state['process']['shell_graph']['jobs']['scalars']['shell_pgrp'] == node['pgid'],
                    'Bash native process-group cache differs from its resource identity')
            path = bash_history_path(node, state)
            if path is not None and path != b'/dev/null':
                require(path in files, 'Bash HISTFILE dependency/absence was not captured')
        else:
            require(not children and nodes[node['parent']]['role'] == 'bash', 'Nano resource ancestry differs')
            record = state['backing_file']
            path = unblob(record['path'], 4096)
            filename = unblob(record['filename'], 4096)
            cwd = unblob(node['cwd'], 4096)
            expected = posixpath.normpath(filename if filename.startswith(b'/') else posixpath.join(cwd, filename))
            require(path == expected and path in files and files[path]['kind'] == 'regular',
                    'Nano logical backing file was not captured in the resource graph')
            saved = files[path]
            for key in ['mode', 'uid', 'gid', 'mtime_ns', 'data']:
                require(saved[key] == record[key], 'Nano backing file/resource fingerprint differs: ' + key)


ADAPTERS = MappingProxyType({
    'tmux': Adapter('tmux', 'tmux-3.8'),
    'bash': Adapter('bash', 'bash-5.3.20-readline-8.3.6'),
    'nano': Adapter('nano', 'nano-9.3'),
})


def get_adapter(role, identifier=None):
    adapter = ADAPTERS.get(role)
    if adapter is None or identifier is not None and adapter.identifier != identifier:
        raise UnsupportedState('No registered semantic adapter for this role/version')
    return adapter


def bash_history_path(node, state):
    """Resolve only the admitted scalar HISTFILE; never run a shell expression."""
    objects = state['process']['objects']
    context = objects[state['process']['shell_graph']['variable_contexts']['global_variables']]
    table = objects[context['fields']['table']]
    def text(reference):
        if reference is None:return None
        row = objects[reference]
        return unblob(row['storage'], 16 * 1024 * 1024)[:row['cstring_length']]
    for first in table['buckets']:
        current = first
        while current:
            bucket = objects[current]
            if text(bucket['key']) == b'HISTFILE':
                variable = objects[bucket['data']];fields = variable['fields']
                if fields['attributes'] & 0x1000:return None
                require(variable['value_type'] == 'string' and not fields['attributes'] & 0x800
                        and fields['dynamic_value'] is None, 'Dynamic/array/nameref HISTFILE needs another file adapter')
                value = text(fields['value'])
                if not value:return None
                require(b'\0' not in value, 'HISTFILE contains NUL')
                cwd = unblob(node['cwd'], 4096)
                return posixpath.normpath(value if value.startswith(b'/') else posixpath.join(cwd, value))
            current = bucket['next']
    return None
