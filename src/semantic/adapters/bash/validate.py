# SPDX-License-Identifier: MIT
"""Strict typed-data validation before a Bash target is modified."""
import collections
import re

from .adapter import FIXED_KEYMAPS, KEYMAP_ROOTS, PERSISTENT_SCALARS, PARENT_SCALARS, STRING_ROOTS, MAX_OBJECTS, MAX_BYTES
from .encoding import decoded
from .profile import ADAPTER, ELFS, facts
from .shell_validate import OBJECT_KINDS, validate_shell_graph

SHELL_SCALARS = '''interactive interactive_shell login_shell shell_initialized reading_shell_script
executing executing_builtin executing_command_builtin variable_context sourcelevel sourcenest evalnest funcnest
subshell_environment subshell_level loop_level breaking continuing running_trap parse_and_execute_level
indirection_level return_catch_flag need_here_doc parser_state interrupt_state terminating_signal
last_command_exit_value last_command_exit_signal'''.split()
READLINE_FUNCTIONS = '''rl_last_func rl_startup_hook rl_pre_input_hook rl_event_hook rl_signal_event_hook
rl_input_available_hook rl_getc_function rl_redisplay_function rl_completion_entry_function rl_attempted_completion_function'''.split()
READLINE_STRINGS = '''rl_prompt rl_display_prompt rl_readline_name rl_terminal_name rl_executing_macro
rl_executing_keyseq last_isearch_string noninc_search_string history_search_string'''.split()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def bash_hash(data):
    """Pinned x86 Bash FNV-1 with its signed-char promotion semantics."""
    result = 2166136261
    for value in data:
        result = (result * 16777619) & 0xffffffff
        result ^= (value if value < 128 else value - 256) & 0xffffffff
    return result


def validate_state(state):
    require(isinstance(state, dict) and state.get('schema') == 1 and state.get('adapter') == ADAPTER,
            'Unknown Bash semantic schema/adapter')
    require(set(state) == {'adapter', 'schema', 'logical_id', 'mode', 'process', 'extension',
                           'persistent_scalars', 'integer_arrays', 'tty', 'shellstart', 'builtins', 'traps',
                           'locale_environment', 'startup_locale', 'source_elf_sha256',
                           'runtime_rebuilt', 'capabilities', 'no_source_code_executed', 'foreground_job',
                           'parent_control_scalars'},
            'Unknown/missing Bash section field')
    require(state.get('source_elf_sha256') == {m: v['sha256'] for m, v in ELFS.items()},
            'Bash semantic source ABI is not registered')
    logical = state.get('logical_id')
    require(isinstance(logical, str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_.:/-]{0,159}', logical)
            and not logical.lower().startswith('0x'),
            'Invalid semantic Bash logical ID')
    require(state.get('mode') in ['prompt', 'foreground-child'], 'Unsupported Bash continuation')
    require(state.get('no_source_code_executed') is True, 'Source export did not declare read-only operation')
    expected_capabilities = {'history': True, 'history_undo': True, 'variables_arrays_functions': True,
                             'aliases_completions': True, 'pending_line_undo': state['mode'] == 'prompt',
                             'keymaps_kill_ring': True, 'foreground_nano': state['mode'] == 'foreground-child',
                             'inactive_configured_traps': True, 'active_search': False, 'active_scripts': False}
    require(state['capabilities'] == expected_capabilities, 'Bash capability declaration differs from the adapter')
    rebuilt = state['runtime_rebuilt']
    mandatory = {'native-parser-stack', 'TLS', 'allocator', 'CPU-dispatch', 'display-caches'}
    require(isinstance(rebuilt, list) and all(isinstance(item, str) for item in rebuilt)
            and mandatory <= set(rebuilt) <= mandatory | {'inactive-readline-search-context'},
            'Unknown/missing native reconstruction classification')
    metadata = facts()
    proc = state['process']
    require(set(proc) == {'history', 'readline', 'shell_scalars', 'shell_builtin_functions',
                          'objects', 'shell_graph'}, 'Unknown/missing Bash process field')
    require(set(proc['shell_scalars']) == set(SHELL_SCALARS)
            and all(type(value) is int for value in proc['shell_scalars'].values()),
            'Unknown/missing shell scalar field')
    require(set(proc['shell_builtin_functions']) == {'this_shell_builtin', 'last_shell_builtin'},
            'Unknown/missing builtin continuation root')
    objects = proc['objects']
    require(isinstance(objects, dict) and 0 < len(objects) <= MAX_OBJECTS, 'Bash object count outside bounds')
    prefix = 'process:' + logical + '/'

    def ref(oid, kind):
        if oid is None:
            return None
        require(isinstance(oid, str) and oid in objects, 'Dangling Bash object reference')
        require(objects[oid]['kind'] == kind, 'Bash object reference has wrong kind')
        return objects[oid]

    def text(oid):
        obj = ref(oid, 'bytes')
        if obj is None:
            return None
        raw = decoded(obj['storage'])
        length = obj['cstring_length']
        require(type(length) is int and 0 <= length < MAX_BYTES and len(raw) == length + 1
                and raw[-1:] == b'\0' and b'\0' not in raw[:-1],
                'Bash string must contain exactly its semantic bytes and terminator')
        require(type(obj['capacity']) is int and len(raw) <= obj['capacity'] <= MAX_BYTES,
                'Bash string capacity is invalid')
        return raw[:-1]

    for reference in proc['shell_builtin_functions'].values():
        ref(reference, 'function')

    byte_total = 0
    kinds = collections.Counter()
    for oid, obj in objects.items():
        kind = obj['kind']
        require(re.fullmatch(re.escape(prefix + kind + ':') + r'[1-9][0-9]*', oid),
                'Invalid Bash semantic object ID')
        kinds[kind] += 1
        if kind == 'bytes':
            require(set(obj) == {'kind', 'storage', 'cstring_length', 'capacity'}, 'Unexpected byte-object field')
            byte_total += len(text(oid))
        elif kind == 'function':
            require(set(obj) == {'kind', 'module', 'symbols', 'target_binding'} and obj['target_binding'] == 'native-symbol',
                    'Unexpected callback representation')
            require(obj['module'] in ELFS and isinstance(obj['symbols'], list) and 0 < len(obj['symbols']) <= 128,
                    'Invalid callback module/symbol list')
            table = metadata['functions'][obj['module']]
            require(all(name in table for name in obj['symbols']), 'Unknown native callback symbol')
            offsets = {value for name in obj['symbols'] for value in table[name]}
            require(len(offsets) == 1, 'Callback aliases do not resolve to one native function')
        elif kind == 'undo':
            require(set(obj) == {'kind', 'code', 'start', 'end', 'text', 'next'}, 'Unexpected undo field')
            require(obj['code'] in [0, 1, 2, 3] and type(obj['start']) is int and type(obj['end']) is int
                    and -1 <= obj['start'] <= MAX_BYTES and -1 <= obj['end'] <= MAX_BYTES, 'Invalid undo operation')
            text(obj['text']);ref(obj['next'], 'undo')
        elif kind == 'history_entry':
            require(set(obj) == {'kind', 'line', 'timestamp', 'undo'}, 'Unexpected history-entry field')
            require(text(obj['line']) is not None, 'History entry has no line')
            text(obj['timestamp']);ref(obj['undo'], 'undo')
        elif kind == 'keymap':
            require(set(obj) == {'kind', 'entries'} and len(obj['entries']) == 257, 'Invalid keymap')
            for entry in obj['entries']:
                require(set(entry) == {'type', 'binding'} and entry['type'] in [0, 1, 2], 'Invalid keymap entry')
                ref(entry['binding'], {0: 'function', 1: 'keymap', 2: 'bytes'}[entry['type']])
        elif kind in ['history_entries', 'search_lines', 'kill_ring']:
            require(set(obj) == {'kind', 'length', 'null_terminated', 'items'}, 'Unexpected vector field')
            require(type(obj['length']) is int and 0 <= obj['length'] <= 1000000
                    and obj['length'] == len(obj['items']), 'Vector count differs')
            for value in obj['items']:
                ref(value, 'history_entry' if kind == 'history_entries' else 'bytes')
        elif kind in OBJECT_KINDS:
            if 'source_type' in obj:
                require(set(obj) == ({'kind', 'source_type', 'fields', 'value_type'} if kind == 'shell_variable'
                                     else {'kind', 'source_type', 'fields'}), 'Unexpected typed-object field')
                for field in metadata['layouts'][obj['source_type']]['fields']:
                    if field['type_code'] in [8, 5, 21]:
                        value = obj['fields'][field['name']]
                        bits = field['size'] * 8
                        unsigned = field.get('base_type', '').startswith('unsigned')
                        low, high = (0, 2 ** bits) if unsigned else (-2 ** (bits - 1), 2 ** (bits - 1))
                        require(type(value) is int and low <= value < high, 'Typed shell integer overflows its field')
            elif kind in ['positional_parameters', 'directory_stack', 'job_slots', 'environment_vector']:
                allowed = {'kind', 'length', 'null_terminated', 'items'}
                if kind == 'environment_vector':
                    allowed.add('allocation_capacity')
                    require(obj['length'] + 1 <= obj['allocation_capacity'] <= 65537, 'Environment capacity is invalid')
                require(set(obj) == allowed, 'Unexpected shell vector field')
            elif kind == 'hash_table':
                require(set(obj) == {'kind', 'value_type', 'nbuckets', 'nentries', 'buckets'}, 'Unexpected hash-table field')
                require(type(obj['nbuckets']) is int and 0 < obj['nbuckets'] <= 1048576
                        and obj['nbuckets'] & (obj['nbuckets'] - 1) == 0, 'Hash bucket count is not a bounded power of two')
            elif kind == 'hash_bucket':
                require(set(obj) == {'kind', 'value_type', 'key', 'khash', 'times_found', 'data', 'next'}, 'Unexpected bucket field')
                key = text(obj['key'])
                require(key is not None and obj['khash'] == bash_hash(key), 'Hash cache does not match semantic key bytes')
            elif kind == 'command':
                require(set(obj) == {'kind', 'command_type', 'flags', 'line', 'redirects', 'body_type', 'body'}, 'Unexpected command AST field')
            elif kind == 'redirect':
                require(set(obj) == {'kind', 'rflags', 'flags', 'instruction', 'instruction_name', 'redirector', 'redirectee', 'here_doc_eof', 'next'}, 'Unexpected redirect field')
        else:
            raise ValueError('Unsupported Bash object kind: ' + kind)
    require(byte_total <= 256 * 1024 * 1024, 'Bash semantic byte bound exceeded')
    validate_shell_graph(proc)
    context = ref(proc['shell_graph']['variable_contexts']['global_variables'], 'variable_context')
    table = ref(context['fields']['table'], 'hash_table')
    for first in table['buckets']:
        cursor = first
        while cursor is not None:
            bucket = ref(cursor, 'hash_bucket')
            if text(bucket['key']) == b'TMOUT':
                variable = ref(bucket['data'], 'shell_variable');fields = variable['fields']
                if not fields['attributes'] & 0x1000:  # invisible/unset
                    require(variable['value_type'] == 'string' and not fields['attributes'] & 0x800
                            and fields['dynamic_value'] is None,
                            'Dynamic/array/nameref TMOUT needs a timeout adapter')
                    value = text(fields['value'])
                    require(value in [None, b''] or all(char == 48 for char in value),
                            'Nonzero or uncertain TMOUT needs a timeout continuation adapter')
            cursor = bucket['next']
    foreground = state['foreground_job']
    if state['mode'] == 'prompt':
        require(foreground is None and state['parent_control_scalars'] is None
                and proc['shell_graph']['jobs']['c_living'] == 0,
                'Prompt contains a running foreground/background child')
    else:
        require(isinstance(foreground, dict) and set(foreground) == {'slot', 'child_pid', 'job_ref', 'process_ref', 'continuation_proof'}
                and foreground['slot'] == 0, 'Invalid foreground job description')
        require(foreground['continuation_proof'] == 'primary-literal-single-nano-command-v1',
                'Foreground source continuation proof is missing')
        require(isinstance(state['parent_control_scalars'], dict)
                and set(state['parent_control_scalars']) == set(PARENT_SCALARS)
                and all(type(v) is int for v in state['parent_control_scalars'].values()),
                'Foreground native-control scalar set differs')
        job = ref(foreground['job_ref'], 'job')['fields']
        process = ref(foreground['process_ref'], 'process_descriptor')['fields']
        require(job['pipe'] == foreground['process_ref'] and process['next'] == foreground['process_ref']
                and process['pid'] == foreground['child_pid'] == job['pgrp']
                and process['running'] == 1 and process['status'] == 0 and job['state'] == 1,
                'Foreground process/job state differs')
    history = proc['history']
    require(set(history) == {'length', 'base', 'offset', 'entries', 'scalars'}, 'Unexpected history field')
    entries = ref(history['entries'], 'history_entries')
    require(history['length'] == (entries['length'] if entries else 0)
            and 0 <= history['offset'] <= history['length'], 'History dimensions differ')
    line = text(proc['readline']['line_buffer'])
    rl = proc['readline']['scalars']
    require(set(proc['readline']) == {'scalars', 'line_buffer', 'undo', 'saved_history_line', 'strings', 'functions',
                                     'keymaps', 'search_contexts', 'key_sequence_context', 'search_scalars', 'kill_ring'},
            'Unexpected Readline section field')
    require(set(proc['readline']['strings']) == set(READLINE_STRINGS)
            and set(proc['readline']['functions']) == set(READLINE_FUNCTIONS)
            and set(proc['readline']['keymaps']) == {'_rl_keymap', 'rl_executing_keymap', 'rl_binding_keymap'},
            'Unexpected Readline root field')
    require(line is not None and len(line) == rl['rl_end'] and 0 <= rl['rl_point'] <= rl['rl_end'],
            'Current line/cursor differs')
    require(objects[proc['readline']['line_buffer']]['capacity'] >= rl['rl_line_buffer_len'],
            'Current line allocation capacity differs')
    require(rl['rl_done'] == (state['mode'] == 'foreground-child'), 'Accepted-line continuation mismatch')
    require(all(value is None for value in proc['readline']['search_contexts'].values()) and
            proc['readline']['key_sequence_context'] is None, 'Unsupported active Readline continuation')
    for value in proc['readline']['strings'].values():text(value)
    for value in proc['readline']['functions'].values():ref(value, 'function')
    for value in proc['readline']['keymaps'].values():ref(value, 'keymap')
    ref(proc['readline']['undo'], 'undo');ref(proc['readline']['saved_history_line'], 'history_entry')
    extension = state['extension']
    require(set(extension) == {'config_tables', 'fixed_keymaps', 'keymap_roots', 'string_roots', 'function_roots',
                               'environment_roots', 'invalid_env'}, 'Unexpected extension field')
    require(set(extension['environment_roots']) == {'export_env', 'shell_environment', 'environ'},
            'Unexpected environment root')
    require(set(extension['fixed_keymaps']) == set(FIXED_KEYMAPS) and
            set(extension['keymap_roots']) == set(KEYMAP_ROOTS) and
            set(extension['string_roots']) == set(STRING_ROOTS), 'Extension root set differs')
    for group in ['fixed_keymaps', 'keymap_roots']:
        for value in extension[group].values():ref(value, 'keymap')
    for value in extension['string_roots'].values():text(value)
    for value in extension['function_roots'].values():ref(value, 'function')
    for value in extension['environment_roots'].values():ref(value, 'environment_vector')
    ref(extension['invalid_env'], 'hash_table')
    require(set(state['persistent_scalars']) == set(PERSISTENT_SCALARS), 'Backing scalar set differs')
    require(all(type(value) is int for value in state['persistent_scalars'].values()), 'Non-numeric backing scalar')
    require(set(state['integer_arrays']) == {'sigmodes', 'ifs_cmap', 'ifs_firstc', 'pidstat_table'},
            'Unexpected integer array root')
    for name in ['sigmodes', 'ifs_cmap', 'ifs_firstc', 'pidstat_table']:
        rows = metadata['symbols']['bash'].get(name, metadata['symbols']['readline'].get(name))
        require(len(rows) == 1 and len(decoded(state['integer_arrays'][name])) == rows[0][1], 'Integer array size differs')
    require(set(state['tty']) == {'otio', '_rl_tty_chars'}, 'Unexpected application tty cache')
    for name, typ in [('otio', 'struct termios'), ('_rl_tty_chars', '_RL_TTY_CHARS')]:
        fields = metadata['layouts'][typ]['fields']
        require(set(state['tty'][name]) == {field['name'] for field in fields}, 'TTY fields differ from profile')
        for field in fields:
            value = state['tty'][name][field['name']]
            if field['type_code'] == 2:
                require(len(decoded(value)) == field['size'], 'TTY array width differs')
            else:
                require(type(value) is int and 0 <= value < 2 ** (field['size'] * 8), 'Invalid TTY scalar')
    require(set(state['shellstart']) == {'tv_sec', 'tv_usec'} and
            all(type(value) is int for value in state['shellstart'].values()) and
            0 <= state['shellstart']['tv_usec'] < 1000000, 'Invalid SECONDS clock anchor')
    allowed_locales = ['C', 'C.UTF-8', 'C.utf8', 'en_US.UTF-8']
    require(state['startup_locale'] in allowed_locales and set(state['locale_environment']) <= {'LANG'} and
            all(value in allowed_locales for value in state['locale_environment'].values()), 'Unsupported locale profile')
    require(len(state['builtins']) == len({decoded(row['name']) for row in state['builtins']}), 'Duplicate builtin name')
    for row in state['builtins']:
        require(set(row) == {'name', 'function', 'flags'}, 'Unexpected builtin descriptor')
        require(b'\0' not in decoded(row['name']) and type(row['flags']) is int, 'Invalid builtin metadata')
        ref(row['function'], 'function')
    trap_count = metadata['symbols']['bash']['trap_list'][0][1] // 8
    require(len(state['traps']) == trap_count and [row['signal'] for row in state['traps']] == list(range(trap_count)),
            'Trap table dimensions/order differ')
    for row in state['traps']:
        require(row['disposition'] in ['default', 'ignore', 'command'], 'Unknown trap disposition')
        require(set(row) == ({'signal', 'disposition', 'command'} if row['disposition'] == 'command'
                             else {'signal', 'disposition'}), 'Unexpected trap descriptor')
        if row['disposition'] == 'command':
            command = decoded(row['command'])
            require(len(command) <= MAX_BYTES and b'\0' not in command, 'Invalid trap command bytes')
    # Multiple history entries may share a tail. Mark completed chains so a
    # single long undo list is checked in linear time.
    checked_undo = set()
    for oid, obj in objects.items():
        if obj['kind'] != 'undo' or oid in checked_undo:
            continue
        seen = set()
        cursor = oid
        while cursor is not None and cursor not in checked_undo:
            require(cursor not in seen, 'Undo chain contains a cycle')
            seen.add(cursor)
            cursor = objects[cursor]['next']
        checked_undo.update(seen)
    return {'status': 'BASH_SEMANTIC_STATE_VALID', 'objects': len(objects),
            'history_entries': history['length'], 'semantic_bytes': byte_total,
            'object_kinds': dict(kinds), 'source_code_executed': False}
