# SPDX-License-Identifier: MIT
"""Graph-ID-independent readback of declared Bash user semantics.

Only documented allocation/cache quantities are omitted. Application state is
never accepted solely because a marker variable or history text survived.
"""
import hashlib
import json
import struct

from .encoding import decoded, encoded
from .validate import validate_state

DERIVED_SCALARS = {'array_needs_making', 'export_env_size', 'export_env_index'}


def semantic_view(state):
    validate_state(state)
    proc = state['process'];objects = proc['objects']

    def text(reference):
        if reference is None:return None
        obj = objects[reference]
        return encoded(decoded(obj['storage'])[:obj['cstring_length']])

    def graph(reference):
        identities = {}
        pending = []
        rows = []

        def walk(value):
            # Object IDs form a potentially very deep graph, including cycles.
            # Queue each object once; recursion here is only over the shallow
            # dictionaries/lists in a single record (e.g. keymap entries).
            if isinstance(value, str) and value in objects:
                if value not in identities:
                    identities[value] = len(pending)
                    pending.append(value)
                return {'ref': identities[value]}
            if isinstance(value, dict):
                return {key: walk(item) for key, item in sorted(value.items())}
            if isinstance(value, list):
                return [walk(item) for item in value]
            return value

        start = walk(reference)
        for oid in pending:
            obj = objects[oid]
            kind = obj['kind']
            if kind == 'bytes':
                body = {'kind': 'bytes', 'value': text(oid)}
            elif kind == 'hash_table':
                entries = []
                for current in obj['buckets']:
                    while current:
                        bucket = objects[current]
                        entries.append((decoded(objects[bucket['key']]['storage']), bucket))
                        current = bucket['next']
                body = {'kind': kind, 'value_type': obj['value_type'], 'entries': []}
                for _, bucket in sorted(entries, key=lambda row: row[0]):
                    row = {'key': text(bucket['key']), 'value': walk(bucket['data'])}
                    if obj['value_type'] == 'path':
                        row['hits'] = bucket['times_found']
                    body['entries'].append(row)
            elif kind == 'indexed_array':
                fields = obj['fields']
                head = fields['head']
                current = objects[head]['fields']['next'] if head else None
                items = []
                while current and current != head:
                    item = objects[current]['fields']
                    items.append((item['ind'], item['value']))
                    current = item['next']
                body = {'kind': kind, 'max_index': fields['max_index'],
                        'items': [{'index': index, 'value': text(item)} for index, item in sorted(items)]}
            else:
                body = {}
                for key, item in sorted(obj.items()):
                    if key in ('capacity', 'allocation_capacity'):
                        continue
                    if key == 'fields':
                        item = dict(item)
                        if kind == 'shell_variable':
                            item.pop('exportstr', None)
                        if kind == 'completion_spec':
                            item.pop('refcount', None)
                    body[key] = walk(item)
            rows.append(body)
        return {'root': start, 'objects': rows}

    history = proc['history'];readline = proc['readline'];shell = proc['shell_graph'];jobs = shell['jobs']
    history_scalars = {name: value for name, value in history['scalars'].items() if name != 'history_size'}
    readline_scalars = {name: value for name, value in readline['scalars'].items()
                        if name not in ['rl_readline_state', 'rl_line_buffer_len', '_rl_executing_keyseq_size']}
    slots = objects[jobs['slots']]['items'] if jobs['slots'] else []
    job_values = {name: value for name, value in jobs.items()
                  if type(value) is int and name != 'j_jobslots'}
    return {
        'schema': 1, 'adapter': state['adapter'], 'logical_id': state['logical_id'], 'mode': state['mode'],
        'history': {'length': history['length'], 'base': history['base'], 'offset': history['offset'],
                    'entries': graph(history['entries']), 'scalars': history_scalars},
        'readline': {'line': text(readline['line_buffer']), 'undo': graph(readline['undo']),
                     'saved_history_line': graph(readline['saved_history_line']), 'scalars': readline_scalars,
                     'strings': {name: text(ref) for name, ref in readline['strings'].items()
                                 if name != 'rl_display_prompt'},
                     'functions': {name: graph(ref) for name, ref in readline['functions'].items()},
                     'kill_ring': graph(readline['kill_ring']['entries']),
                     'kill_index': readline['kill_ring']['index'],
                     'keymaps': graph({'fixed': state['extension']['fixed_keymaps'],
                                       'active': state['extension']['keymap_roots'],
                                       'readline': readline['keymaps']}),
                     'configuration_strings': {name: text(ref) for name, ref in state['extension']['string_roots'].items()},
                     'hooks': graph(state['extension']['function_roots']),
                     'search_scalars': readline['search_scalars']},
        'shell_scalars': {name: value for name, value in proc['shell_scalars'].items() if name != 'parser_state'},
        'shell_builtin_functions': graph(proc['shell_builtin_functions']),
        'ifs_bytes': {name: state['integer_arrays'][name] for name in ('ifs_cmap', 'ifs_firstc')},
        # Other bits in sigmodes track installation and bookkeeping of native
        # signal handlers. Compare inherited ignores plus the logical trap table.
        'hard_ignored_signals': [number for number, (bits,) in enumerate(
            struct.iter_unpack('<I', decoded(state['integer_arrays']['sigmodes']))) if bits & 2],
        'variables': {name: graph(ref) for name, ref in shell['variable_contexts'].items()},
        'tables': {name: graph(ref) for name, ref in shell['tables'].items()},
        'invalid_environment_variables': graph(state['extension']['invalid_env']),
        'environment_roots': {name: graph(ref) for name, ref in state['extension']['environment_roots'].items()},
        'positional_parameters': graph(shell['positional_parameters']['first_ten']),
        'remaining_positional_parameters': graph(shell['positional_parameters']['rest']),
        'positional_count': shell['positional_parameters']['count'],
        'directory_stack': graph(shell['directory_stack']['entries']),
        'jobs': {'scalars': job_values, 'identity_scalars': jobs['scalars'],
                 'job_references': graph({'occupied_slots': {str(n): ref for n, ref in enumerate(slots) if ref},
                                          'lastmade': jobs['j_lastmade'], 'lastasync': jobs['j_lastasync']}),
                 'pipeline': graph(jobs['pipeline']), 'saved_pipeline': graph(jobs['saved_pipeline']),
                 'background_pid_cache': jobs['background_pid_cache'],
                 'pidstat_table': state['integer_arrays']['pidstat_table']},
        'config_tables': state['extension']['config_tables'],
        'builtins': [{'name': row['name'], 'flags': row['flags'], 'function': graph(row['function'])}
                     for row in state['builtins']],
        'traps': state['traps'],
        'persistent_scalars': {name: value for name, value in state['persistent_scalars'].items()
                               if name not in DERIVED_SCALARS},
        'parent_control_scalars': state['parent_control_scalars'],
        'tty': state['tty'], 'shellstart': state['shellstart'],
        'locale_environment': state['locale_environment'], 'startup_locale': state['startup_locale'],
    }


def compare_states(source, target):
    left, right = semantic_view(source), semantic_view(target)
    differences = []
    def compare(a, b, path):
        if type(a) is not type(b):differences.append(path);return
        if isinstance(a, dict):
            if set(a) != set(b):differences.append(path + '/keys');return
            for key in a:compare(a[key], b[key], path + '/' + key)
        elif isinstance(a, list):
            if len(a) != len(b):differences.append(path + '/length');return
            for index, (x, y) in enumerate(zip(a, b)):compare(x, y, path + '/' + str(index))
        elif a != b:differences.append(path)
    compare(left, right, '')
    hashes = [hashlib.sha256(json.dumps(view, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
              for view in [left, right]]
    return {'status': 'BASH_USER_SEMANTICS_EQUAL' if not differences else 'BASH_USER_SEMANTICS_DIFFER',
            'differences': differences, 'source_sha256': hashes[0], 'target_sha256': hashes[1],
            'normalizations': ['string/vector allocation capacities', 'hash bucket count/order and variable lookup cache hits',
                               'variable export-string cache', 'indexed-array cached lastref', 'completion reference count',
                               'native parser/display flags, derived display prompt and signal-handler bookkeeping', 'history allocation window', 'native job slot capacity',
                               'environment regeneration/cache allocation bookkeeping'],
            'user_text_printed': False}
