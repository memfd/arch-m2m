# SPDX-License-Identifier: MIT
"""Generate a target-local allocation plan from validated semantic objects."""
import json
from pathlib import Path
import struct

from .adapter import SPECIAL_VARIABLES, need
from .compiler_core import FullPlan
from .encoding import decoded, digest
from .profile import ADAPTER


class NativePlan(FullPlan):
    def __init__(self, proc):
        super().__init__(proc)
        self.pending_pointers = []

    def ptr(self, index, offset, reference):
        # FullPlan builds all objects. Resolve links only after every object
        # has its allocation ID, including forward links and circular arrays.
        if reference is not None:
            self.pending_pointers.append((index, offset, reference))

    def build(self, heap_only=False):
        super().build(heap_only)
        for index, offset, ref in self.pending_pointers:
            target = self.external(ref) if self.objects[ref]['kind'] == 'function' else self.ids[ref]
            self.relocations.append([index, offset, target])
        self.pending_pointers.clear()
        return self

    def add(self, reference):
        if reference is None or reference in self.ids:
            return self.ids.get(reference)
        obj = self.objects[reference]
        if obj['kind'] != 'environment_vector':
            return super().add(reference)
        index = len(self.records)
        self.ids[reference] = index
        self.records.append(bytearray(max(obj['length'] + 1, obj['allocation_capacity']) * 8))
        for number, item in enumerate(obj['items']):
            self.ptr(index, number * 8, item)
        return index


def plan_import(state):
    from .validate import validate_state
    validate_state(state)
    proc = dict(state['process'], logical_id=state['logical_id'])
    plan = NativePlan(proc).build(heap_only=True)
    mode = state['mode']
    selected = {}
    groups = {'history', 'readline_line_requires_continuation', 'readline_functions', 'shell_builtin_continuation',
              'readline_kill_ring', 'variables_requires_special_backing_globals',
              'shell_tables', 'positional_parameters', 'directory_stack',
              'jobs_requires_pid_mapping', 'background_pid_cache_requires_pid_mapping'}
    for entry in plan.staged_globals:
        name, group = entry['name'], entry['group']
        if group in groups:
            selected[name] = dict(entry)
        elif group == 'readline_scalars_requires_continuation' and name not in ['rl_readline_state', 'rl_done']:
            selected[name] = dict(entry)
        elif group == 'readline_strings' and name not in ['rl_prompt', 'rl_display_prompt', 'rl_terminal_name', 'rl_readline_name']:
            selected[name] = dict(entry)
        elif group == 'readline_search_memory_requires_version_mapping':
            name = {'rl_history_search_pos': '_rl_history_search_pos'}.get(name, name)
            selected[name] = dict(entry, name=name)
    extension = state['extension']
    for key, group in [('keymap_roots', 'readline_keymap_aliases'),
                       ('string_roots', 'readline_and_environment_configuration'),
                       ('function_roots', 'readline_native_hooks'),
                       ('environment_roots', 'environment_cache')]:
        for name, reference in extension[key].items():
            selected[name] = {'name': name, 'kind': 'pointer', 'object': plan.add(reference), 'group': group}
    selected['invalid_env'] = {'name': 'invalid_env', 'kind': 'pointer',
                               'object': plan.add(extension['invalid_env']), 'group': 'invalid_environment_variables'}
    for name in ['_rl_iscxt', '_rl_nscxt', '_rl_kscxt', '_rl_callback_func', '_rl_callback_data', 'rl_linefunc']:
        selected[name] = {'name': name, 'kind': 'pointer', 'object': None, 'group': 'inactive_native_continuation'}
    for name, value in state['persistent_scalars'].items():
        selected[name] = {'name': name, 'kind': 'integer', 'value': value, 'group': 'audited_semantic_backing_scalar'}
    selected['dollar_dollar_pid'] = {'name': 'dollar_dollar_pid', 'kind': 'runtime_pid', 'group': 'actual_kernel_identity'}
    for name in ['last_asynchronous_pid', 'last_made_pid']:
        selected[name] = {'name': name, 'kind': 'integer',
                          'value': proc['shell_graph']['jobs']['scalars'][name],
                          'group': 'historical_process_identity'}
    if mode == 'foreground-child':
        omitted = {'readline_line_requires_continuation', 'jobs_requires_pid_mapping',
                   'background_pid_cache_requires_pid_mapping', 'historical_process_identity',
                   'shell_builtin_continuation', 'readline_keymap_aliases'}
        selected = {name: entry for name, entry in selected.items()
                    if entry['group'] not in omitted
                    and not (entry['group'] == 'readline_scalars_requires_continuation'
                             and name not in ['rl_editing_mode', 'rl_insert_mode'])
                    and name not in ['rl_last_func', 'rl_executing_keyseq', 'rl_executing_macro',
                                     'the_printed_command_except_trap']}
    if mode == 'prompt':
        selected['pidstat_table'] = {'name': 'pidstat_table', 'kind': 'bytes',
                                     'storage': state['integer_arrays']['pidstat_table'],
                                     'group': 'background_pid_index_cache'}
    variables = {}
    def text(reference):
        if reference is None:
            return None
        obj = proc['objects'][reference]
        return decoded(obj['storage'])[:obj['cstring_length']]
    for reference, obj in proc['objects'].items():
        if obj['kind'] == 'shell_variable':
            name = text(obj['fields']['name'])
            if name not in variables or not obj['fields']['attributes'] & 8:
                variables[name] = reference
    if b'BASH_COMPAT' not in variables:
        selected.pop('shell_compatibility_level', None)
    plan.globals = list(selected.values())
    records = []
    for record in plan.records:
        need(record is not None and 0 < len(record) <= 16 * 1024 * 1024, 'Invalid native allocation size')
        records.append(bytes(record))
    body = bytearray(b'BASHIMP1' + struct.pack('<Q', len(records)))
    for record in records:
        body += struct.pack('<Q', len(record)) + record
    descriptor = {
        'schema': 'bash-native-target-plan/v1', 'adapter': ADAPTER,
        'logical_id': state['logical_id'], 'mode': mode,
        'object_count': len(records), 'object_sizes': list(map(len, records)),
        'object_ids': plan.ids, 'relocations': plan.relocations,
        'external_functions': plan.externals, 'globals': plan.globals,
        'fixed_keymaps': {name: plan.ids[ref] for name, ref in extension['fixed_keymaps'].items()},
        'config_tables': extension['config_tables'], 'builtins': state['builtins'], 'traps': state['traps'],
        'runtime_variable_objects': {name: plan.ids[variables[name.encode()]]
                                     for name in ['BASH_VERSION', 'BASH_VERSINFO', 'PPID', 'UID', 'EUID']
                                     if name.encode() in variables},
        'ifs_variable_object': plan.ids[variables[b'IFS']] if b'IFS' in variables else None,
        'prompt_object': plan.ids[proc['readline']['strings']['rl_prompt']]
                         if proc['readline']['strings']['rl_prompt'] else None,
        'special_variable_names': [name.decode('ascii') for name in variables if name in SPECIAL_VARIABLES],
        'tty': state['tty'], 'integer_arrays': state['integer_arrays'],
        'shellstart': state['shellstart'], 'locale_environment': state['locale_environment'],
        'startup_locale': state['startup_locale'],
        'heap_sha256': digest(body), 'target_only': True,
        'accepted_line_replayed': False, 'foreground_child_requires_native_launch_and_finalize': mode == 'foreground-child',
    }
    return descriptor, bytes(body)


def write_target_plan(state, directory):
    """Write only to a new private target scratch directory, never the archive."""
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    descriptor, heap = plan_import(state)
    for name, data in [('plan.json', json.dumps(descriptor, sort_keys=True).encode() + b'\n'),
                       ('heap.bin', heap), ('state.json', json.dumps(state, sort_keys=True).encode() + b'\n')]:
        path = directory / name
        with path.open('xb') as stream:
            stream.write(data)
        path.chmod(0o600)
    return descriptor
