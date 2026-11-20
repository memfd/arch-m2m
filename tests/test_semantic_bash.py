# SPDX-License-Identifier: MIT
"""Public generated graphs only; no process memory or recovery payloads."""
import copy
import json
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from semantic.adapters.bash import validate_state, plan_import, construction_environment, construction_signals, compare_states
from semantic.adapters.bash.adapter import FIXED_KEYMAPS, KEYMAP_ROOTS, STRING_ROOTS, PERSISTENT_SCALARS, NativeExporter
from semantic.adapters.bash.encoding import encoded, decoded
from semantic.adapters.bash.live import child_environment_vector
from semantic.adapters.bash.profile import ADAPTER, ELFS, facts
from semantic.adapters.bash.validate import SHELL_SCALARS, READLINE_FUNCTIONS
from semantic.adapters.bash.validate import bash_hash


def generated_state():
    metadata = facts();objects = {};counter = {}
    def node(kind, **fields):
        counter[kind] = counter.get(kind, 0) + 1
        reference = 'process:public/' + kind + ':' + str(counter[kind])
        objects[reference] = dict(kind=kind, **fields)
        return reference
    def string(value, capacity=None):
        return node('bytes', storage=encoded(value + b'\0'), cstring_length=len(value), capacity=capacity or len(value) + 1)
    empty = string(b'', 256);line = string(b"printf '%s' '\xff'", 256);terminal = string(b'xterm-256color')
    entry = node('history_entry', line=line, timestamp=string(b'#1700000000'), undo=None)
    history = node('history_entries', length=1, null_terminated=True, items=[entry])
    table = node('hash_table', value_type='variable', nbuckets=1, nentries=0, buckets=[None])
    context = node('variable_context', source_type='VAR_CONTEXT', fields={'name': None, 'scope': 0, 'flags': 0,
                    'up': None, 'down': None, 'table': table})
    fixed = {name: node('keymap', entries=[{'type': 0, 'binding': None} for _ in range(257)]) for name in FIXED_KEYMAPS}
    positional = node('positional_parameters', length=10, null_terminated=False, items=[None] * 10)
    jobstats = {f['name']: (None if f['type_code'] == 1 else 0) for f in metadata['layouts']['struct jobstats']['fields']}
    jobstats.update(slots=None, pipeline=None, saved_pipeline=None,
                    scalars={n: 0 for n in ['pipeline_pgrp', 'last_asynchronous_pid', 'last_made_pid', 'shell_pgrp', 'terminal_pgrp', 'shell_tty', 'job_control']},
                    background_pid_cache={'head': 0, 'nalloc': 0, 'npid': 0, 'slots': []})
    history_scalars = {name: 0 for name in ['history_max_entries', 'history_size', 'history_stifled', 'history_lines_this_session',
                       'history_lines_in_file', 'history_lines_read_from_file', 'history_lines_written_to_file', 'history_write_timestamps',
                       'history_multiline_entries', 'history_expansion_char', 'history_subst_char', 'history_comment_char']}
    history_scalars['history_size'] = 2
    readline_scalars = {name: 0 for name in ['rl_point', 'rl_end', 'rl_mark', 'rl_done', 'rl_readline_state', 'rl_line_buffer_len',
                       'rl_editing_mode', 'rl_insert_mode', 'rl_pending_input', 'rl_key_sequence_length', '_rl_executing_keyseq_size',
                       'rl_executing_key', '_rl_history_saved_point', '_rl_history_preserve_point']}
    readline_scalars.update(rl_line_buffer_len=256, rl_point=len(decoded(objects[line]['storage']))-1,
                            rl_end=len(decoded(objects[line]['storage']))-1, rl_readline_state=0x4000e)
    strings = {name: None for name in ['rl_prompt', 'rl_display_prompt', 'rl_readline_name', 'rl_terminal_name', 'rl_executing_macro',
                                     'rl_executing_keyseq', 'last_isearch_string', 'noninc_search_string', 'history_search_string']}
    strings['rl_prompt'] = empty;strings['rl_terminal_name'] = terminal
    process = {'objects': objects, 'history': {'length': 1, 'base': 1, 'offset': 1, 'entries': history, 'scalars': history_scalars},
               'readline': {'scalars': readline_scalars, 'line_buffer': line, 'undo': None, 'saved_history_line': None,
                            'strings': strings, 'functions': {name: None for name in READLINE_FUNCTIONS},
                            'keymaps': {name: fixed['emacs_standard_keymap'] for name in ['_rl_keymap', 'rl_executing_keymap', 'rl_binding_keymap']},
                            'search_contexts': {'_rl_iscxt': None, '_rl_nscxt': None},
                            'key_sequence_context': None, 'search_scalars': {}, 'kill_ring': {'length': 0, 'index': 0, 'max_length': 10, 'entries': None}},
               'shell_scalars': {name: 0 for name in SHELL_SCALARS},
               'shell_builtin_functions': {'this_shell_builtin': None, 'last_shell_builtin': None},
               'shell_graph': {'variable_contexts': {'shell_variables': context, 'global_variables': context},
                               'tables': {n: None for n in ['temporary_env', 'shell_functions', 'shell_function_defs', 'aliases', 'hashed_filenames', 'prog_completes']},
                               'positional_parameters': {'first_ten': positional, 'rest': None, 'count': 0},
                               'directory_stack': {'count': 0, 'capacity': 0, 'entries': None}, 'jobs': jobstats}}
    arrays = {}
    for name in ['sigmodes', 'ifs_cmap', 'ifs_firstc', 'pidstat_table']:
        rows = metadata['symbols']['bash'].get(name, metadata['symbols']['readline'].get(name))
        arrays[name] = encoded(bytes(rows[0][1]))
    tty = {}
    for name, typ in [('otio', 'struct termios'), ('_rl_tty_chars', '_RL_TTY_CHARS')]:
        tty[name] = {f['name']: encoded(bytes(f['size'])) if f['type_code'] == 2 else 0 for f in metadata['layouts'][typ]['fields']}
    return {'adapter': ADAPTER, 'schema': 1, 'logical_id': 'public', 'mode': 'prompt', 'process': process,
            'extension': {'fixed_keymaps': fixed, 'keymap_roots': {n: fixed['emacs_standard_keymap'] for n in KEYMAP_ROOTS},
                          'string_roots': {n: None for n in STRING_ROOTS}, 'function_roots': {},
                          'environment_roots': {n: None for n in ['export_env', 'shell_environment', 'environ']}, 'invalid_env': None,
                          'config_tables': {n: [] for n in ['shell_flags', 'o_options', 'shopt_vars', 'boolean_varlist']}},
            'persistent_scalars': {n: 0 for n in PERSISTENT_SCALARS}, 'integer_arrays': arrays, 'tty': tty,
            'shellstart': {'tv_sec': 1700000000, 'tv_usec': 0}, 'builtins': [],
            'traps': [{'signal': n, 'disposition': 'default'} for n in range(68)],
            'locale_environment': {'LANG': 'C.UTF-8'}, 'startup_locale': 'C.UTF-8',
            'source_elf_sha256': {n: row['sha256'] for n, row in ELFS.items()},
            'runtime_rebuilt': ['native-parser-stack', 'TLS', 'allocator', 'CPU-dispatch', 'display-caches'],
            'capabilities': {'history': True, 'history_undo': True, 'variables_arrays_functions': True,
                             'aliases_completions': True, 'pending_line_undo': True,
                             'keymaps_kill_ring': True, 'foreground_nano': False,
                             'inactive_configured_traps': True, 'active_search': False, 'active_scripts': False},
            'no_source_code_executed': True,
            'foreground_job': None, 'parent_control_scalars': None}


class SemanticBash(unittest.TestCase):
    def test_typed_graph_and_target_only_relocations(self):
        state = generated_state();validate_state(state);plan, heap = plan_import(state)
        self.assertTrue(plan['target_only']);self.assertTrue(heap.startswith(b'BASHIMP1'))
        self.assertEqual(plan['object_count'], len(plan['object_sizes']))
        self.assertIn(b'\xff', heap)
        self.assertNotIn('module_bases', json.dumps(state))

    def test_arbitrary_bytes_and_capacity_do_not_capture_allocation_tail(self):
        class Memory:
            def read(self, address, size):
                raw = b'value\0' + b'STALE POINTER TAIL' + bytes(4096)
                return raw[address - 4096:address - 4096 + size]
        reader = NativeExporter(Memory(), 'public', {'bash': 0x10000000, 'readline': 0x20000000})
        reference = reader.string(4096, capacity=128)
        self.assertEqual(decoded(reader.objects[reference]['storage']), b'value\0')
        self.assertEqual(reader.objects[reference]['capacity'], 128)

    def test_aliased_environment_capacity_is_not_shrunk(self):
        class Memory:
            def read(self, address, size):
                data = {4096: struct.pack('<QQ', 8192, 0)}
                if 4096 <= address < 4112:return data[4096][address-4096:address-4096+size]
                return (b'A=B\0' + bytes(4096))[address-8192:address-8192+size]
        reader = NativeExporter(Memory(), 'public', {'bash': 0x10000000, 'readline': 0x20000000})
        first = reader.environment(4096, capacity=64);second = reader.environment(4096)
        self.assertEqual(first, second);self.assertEqual(reader.objects[first]['allocation_capacity'], 64)

    def test_dangling_reference_and_undo_cycle_are_rejected(self):
        state = generated_state();state['process']['readline']['undo'] = 'process:public/undo:99'
        with self.assertRaisesRegex(ValueError, 'Dangling'):validate_state(state)
        state = generated_state();reference = 'process:public/undo:1'
        state['process']['objects'][reference] = {'kind': 'undo', 'code': 1, 'start': 0, 'end': 1, 'text': None, 'next': reference}
        state['process']['readline']['undo'] = reference
        with self.assertRaisesRegex(ValueError, 'cycle'):validate_state(state)

    def test_unknown_native_address_field_rejected(self):
        state = generated_state();state['source_address'] = 0x7f000000
        with self.assertRaisesRegex(ValueError, 'section field'):validate_state(state)
        state = generated_state();obj = next(o for o in state['process']['objects'].values() if o['kind'] == 'bytes')
        obj['source_pointer'] = 0x7f000000
        with self.assertRaisesRegex(ValueError, 'byte-object'):validate_state(state)

    def test_corrupted_byte_hash_rejected(self):
        state = generated_state();obj = next(o for o in state['process']['objects'].values() if o['kind'] == 'bytes')
        obj['storage']['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'hash'):validate_state(state)

    def test_configured_inactive_trap_is_data_not_executed(self):
        state = generated_state();state['traps'][10] = {'signal': 10, 'disposition': 'command', 'command': encoded(b'never-evaluate-this')}
        validate_state(state);plan, _ = plan_import(state)
        self.assertEqual(decoded(plan['traps'][10]['command']), b'never-evaluate-this')

    def test_constructor_environment_and_inherited_signal_policy(self):
        state = generated_state();self.assertEqual(construction_environment(state)['LANG'], 'C.UTF-8')
        modes = bytearray(decoded(state['integer_arrays']['sigmodes']));struct.pack_into('<I', modes, 13 * 4, 2)
        state['integer_arrays']['sigmodes'] = encoded(modes)
        self.assertEqual(construction_signals(state), [13])

    def test_actual_child_environment_rejects_loader_overrides(self):
        state = generated_state()
        self.assertEqual(child_environment_vector(state, [b'LANG=C.UTF-8', b'PAYLOAD=$(not-run)']),
                         [b'LANG=C.UTF-8', b'PAYLOAD=$(not-run)'])
        for value in [b'LD_PRELOAD=x', b'GLIBC_TUNABLES=x', b'GCONV_PATH=x', b'LOCPATH=x']:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'override'):
                child_environment_vector(state, [value])
        with self.assertRaisesRegex(ValueError, 'cache is stale'):
            child_environment_vector(state)

    def test_semantic_comparison_ignores_only_declared_allocation_caches(self):
        source = generated_state();target = copy.deepcopy(source)
        for obj in target['process']['objects'].values():
            if obj['kind'] == 'bytes':obj['capacity'] += 16
        target['persistent_scalars']['array_needs_making'] = 1
        self.assertEqual(compare_states(source, target)['status'], 'BASH_USER_SEMANTICS_EQUAL')
        target['process']['history']['base'] += 1
        result = compare_states(source, target)
        self.assertEqual(result['status'], 'BASH_USER_SEMANTICS_DIFFER')
        self.assertIn('/history/base', result['differences'])

    def test_readback_compares_live_configuration_and_named_keymap_identity(self):
        source = generated_state()
        target = copy.deepcopy(source)
        # All fixture maps have identical bindings. Selecting a different
        # named map still changes where a subsequent bind operation applies.
        selected = target['extension']['fixed_keymaps']['vi_insertion_keymap']
        target['process']['readline']['keymaps']['_rl_keymap'] = selected
        target['extension']['keymap_roots']['_rl_keymap'] = selected
        self.assertEqual(compare_states(source, target)['status'], 'BASH_USER_SEMANTICS_DIFFER')

        for state, separators in ((source, b' :'), (target, b' ,')):
            ref = 'process:public/bytes:99'
            state['process']['objects'][ref] = {'kind': 'bytes', 'storage': encoded(separators + bytes(1)),
                                               'cstring_length': 2, 'capacity': 3}
            state['extension']['string_roots']['rl_completer_word_break_characters'] = ref
        target['process']['readline']['keymaps'] = copy.deepcopy(source['process']['readline']['keymaps'])
        target['extension']['keymap_roots'] = copy.deepcopy(source['extension']['keymap_roots'])
        result = compare_states(source, target)
        self.assertEqual(result['status'], 'BASH_USER_SEMANTICS_DIFFER')
        self.assertTrue(any('/configuration_strings/rl_completer_word_break_characters' in path
                            for path in result['differences']))
        # A callback may be installed outside the small subset of public rl_* roots.
        target = copy.deepcopy(source)
        symbol = next(name for name, rvas in facts()['functions']['readline'].items() if len(rvas) == 1)
        callback = 'process:public/function:1'
        target['process']['objects'][callback] = {'kind': 'function', 'module': 'readline',
            'symbols': [symbol], 'target_binding': 'native-symbol'}
        source['extension']['function_roots']['rl_completion_display_matches_hook'] = None
        target['extension']['function_roots']['rl_completion_display_matches_hook'] = callback
        self.assertEqual(compare_states(source, target)['status'], 'BASH_USER_SEMANTICS_DIFFER')

    def test_long_native_array_and_shared_undo_through_export_import_and_comparison(self):
        length = 2048
        layouts = facts()['layouts']
        data = bytearray(256 * 1024)
        class Memory:
            def read(self, address, size):
                return bytes(data[address:address + size])
        def put(address, typ, **values):
            for field in layouts[typ]['fields']:
                name = field['name']
                if name in values:
                    start = address + field['bitpos'] // 8
                    size = field['size']
                    data[start:start + size] = values[name].to_bytes(size, 'little', signed=values[name] < 0)

        array, elements, undos, strings = 256, 4096, 96 * 1024, 200 * 1024
        stride = layouts['ARRAY_ELEMENT']['size']
        step = layouts['UNDO_LIST']['size']
        data[strings:strings + 2] = b'x\0'
        data[strings + 2:strings + 4] = b'A\0'
        put(array, 'ARRAY', max_index=length-1, num_elements=length, head=elements,
            lastref=elements + length * stride)
        for i in range(length + 1):
            put(elements + i * stride, 'ARRAY_ELEMENT', ind=i-1, value=strings if i else 0,
                next=elements + (i+1) % (length+1) * stride, prev=elements + (i-1) % (length+1) * stride)
        for i in range(length):
            put(undos + i * step, 'UNDO_LIST', next=undos + (i+1) * step if i+1 < length else 0,
                what=1, start=i, end=i+1, text=0)

        reader = NativeExporter(Memory(), 'public', {'bash': 0x10000000, 'readline': 0x20000000})
        state = generated_state()
        objects = state['process']['objects']
        for ref, row in objects.items():
            reader.serial[row['kind']] = max(reader.serial[row['kind']], int(ref.rsplit(':', 1)[1]))
        container = reader.array(array)
        head = reader.objects[container]['fields']['head']
        tail = reader.objects[container]['fields']['lastref']
        self.assertEqual(reader.objects[tail]['fields']['next'], head)
        self.assertEqual(reader.objects[head]['fields']['prev'], tail)
        undo = reader.undo(undos)
        suffix = reader.undo(undos + (length - 1) * step)
        self.assertEqual(reader.serial['undo'], length)
        name = reader.string(strings + 2)
        objects.update(reader.objects)
        var = 'process:public/shell_variable:1'; bucket = 'process:public/hash_bucket:1'
        objects[var] = {'kind': 'shell_variable', 'source_type': 'SHELL_VAR', 'value_type': 'indexed_array',
                        'fields': {'name': name, 'value': container, 'attributes': 4, 'assign_func': None,
                                   'dynamic_value': None, 'exportstr': None, 'context': 0}}
        objects[bucket] = {'kind': 'hash_bucket', 'value_type': 'variable', 'key': name, 'data': var,
                           'next': None, 'times_found': 0, 'khash': bash_hash(b'A')}
        table = objects[objects[state['process']['shell_graph']['variable_contexts']['global_variables']]['fields']['table']]
        table.update(nentries=1, buckets=[bucket])
        state['process']['readline']['undo'] = undo
        entries = objects[state['process']['history']['entries']]['items']
        objects[entries[0]]['undo'] = suffix
        validate_state(state)
        plan, heap = plan_import(state)
        ids = plan['object_ids']
        next_off = next(f['bitpos']//8 for f in layouts['ARRAY_ELEMENT']['fields'] if f['name']=='next')
        self.assertIn([ids[tail], next_off, ids[head]], plan['relocations'])
        self.assertTrue(heap)
        restored = json.loads(json.dumps(state, sort_keys=True))
        self.assertEqual(compare_states(state, restored)['status'], 'BASH_USER_SEMANTICS_EQUAL')
        restored['process']['objects'][suffix]['end'] += 1
        self.assertEqual(compare_states(state, restored)['status'], 'BASH_USER_SEMANTICS_DIFFER')
        restored['process']['objects'][suffix]['next'] = undo
        with self.assertRaisesRegex(ValueError, 'cycle'):
            validate_state(restored)

    def test_graph_id_renumbering_preserves_semantic_view(self):
        source = generated_state();objects = source['process']['objects']
        rename = {name: name.rsplit(':', 1)[0] + ':' + str(int(name.rsplit(':', 1)[1]) + 100) for name in objects}
        def change(value):
            if isinstance(value, dict):return {rename.get(k, k): change(v) for k, v in value.items()}
            if isinstance(value, list):return [change(v) for v in value]
            if isinstance(value, str):return rename.get(value, value)
            return value
        target = change(source)
        self.assertEqual(compare_states(source, target)['status'], 'BASH_USER_SEMANTICS_EQUAL')

    def test_common_process_identifier_and_no_address_identifier(self):
        state = generated_state()
        serialized = json.dumps(state).replace('process:public/', 'process:process:201/')
        state = json.loads(serialized);state['logical_id'] = 'process:201'
        validate_state(state)
        state['logical_id'] = '0x7fff1234'
        with self.assertRaisesRegex(ValueError, 'logical ID'):validate_state(state)

    def test_tmout_is_rejected_without_a_timeout_continuation_adapter(self):
        def with_timeout(value, attributes=0):
            state = generated_state();objects = state['process']['objects']
            def string(data):
                number = max(int(key.rsplit(':', 1)[1]) for key, row in objects.items() if row['kind'] == 'bytes') + 1
                key = 'process:public/bytes:' + str(number)
                objects[key] = {'kind': 'bytes', 'storage': encoded(data + b'\0'),
                                'cstring_length': len(data), 'capacity': len(data) + 1}
                return key
            name = string(b'TMOUT');value = string(value)
            variable = 'process:public/shell_variable:1';bucket = 'process:public/hash_bucket:1'
            objects[variable] = {'kind': 'shell_variable', 'source_type': 'SHELL_VAR', 'value_type': 'string',
                'fields': {'name': name, 'value': value, 'exportstr': None, 'dynamic_value': None,
                           'assign_func': None, 'attributes': attributes, 'context': 0}}
            objects[bucket] = {'kind': 'hash_bucket', 'value_type': 'variable', 'key': name,
                'khash': bash_hash(b'TMOUT'), 'times_found': 0, 'data': variable, 'next': None}
            context = objects[state['process']['shell_graph']['variable_contexts']['global_variables']]
            table = objects[context['fields']['table']];table.update(nentries=1, buckets=[bucket])
            return state
        for value in [b'', b'0', b'000']:
            validate_state(with_timeout(value))
        for value in [b'1', b'60', b'-1', b' 0', b'10+20', b'other_variable']:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'TMOUT'):
                validate_state(with_timeout(value))
        with self.assertRaisesRegex(ValueError, 'nameref TMOUT'):
            validate_state(with_timeout(b'0', attributes=0x800))

    def test_source_readline_deadline_is_not_silently_discarded(self):
        class Memory:
            armed_address = None
            def read(self, address, size):
                return b'\1' + bytes(size - 1) if address == self.armed_address else bytes(size)
        memory = Memory();exporter = NativeExporter(memory, 'public', {'bash': 0x10000000, 'readline': 0x20000000})
        exporter.reject_readline_timeouts()
        for name in ['timeout_duration', 'timeout_point']:
            memory.armed_address = exporter.sym(name)[0]
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Readline timeout'):
                exporter.reject_readline_timeouts()


if __name__ == '__main__':
    unittest.main()
