# SPDX-License-Identifier: MIT
"""Semantic export of the supported native Bash/Readline boundary.

The caller supplies an owned, frozen memory reader. Reading never invokes an
inferior function. ABI offsets are adapter metadata, never snapshot addresses.
"""
import collections
import re
import shlex
import struct

from .encoding import encoded, decoded
from .graph import ShellExporter
from .profile import ADAPTER, ELFS, facts

MAX_OBJECTS = 500000
MAX_BYTES = 16 * 1024 * 1024

# These backing values were classified in the native full-state migration.
# Runtime parser frames, display caches, allocator state and signal handlers
# are deliberately not in this list.
PERSISTENT_SCALARS = '''seconds_value_assigned shell_start_time last_random_value
rseed last_rand32 seeded_subshell shell_level line_number line_number_base
function_line_number login_shell last_command_exit_value last_command_exit_signal
history_control history_quoting_state double_quotes_inhibit_history_expansion
history_quotes_inhibit_expansion history_expansion_inhibited enable_history_list
remember_on_history hist_last_line_added hist_last_line_pushed history_file_version
hist_verify history_reediting history_expansion histexp_flag ignoreeof
export_env_index export_env_size array_needs_making _rl_bell_preference
_rl_completion_columns _rl_completion_prefix_display_length rl_completion_query_items
_rl_keyseq_timeout _rl_emacs_modestr_len _rl_vi_cmd_modestr_len _rl_vi_ins_modestr_len
vi_insert_buffer_size current_macro_size current_macro_index
_rl_history_saved_point _rl_history_preserve_point last_isearch_string_len
noninc_history_pos history_string_size sh_optind sh_opterr sh_optopt sh_badopt
shell_compatibility_level subst_lhs_len subst_rhs_len sh_curopt sh_charindex
_rl_history_search_len _rl_history_search_pos _rl_history_search_flags'''.split()
PARENT_SCALARS = ['current_command_number', 'current_command_line_count',
                  'current_command_first_line_saved', 'current_command_line_comment']

STRING_ROOTS = '''vi_insert_buffer prev_line_found history_search_string
noninc_search_string search_string search_match subst_lhs subst_rhs
current_readline_init_file last_isearch_string last_readline_init_file
current_macro rl_special_prefixes rl_completer_quote_characters _rl_comment_begin
rl_basic_quote_characters _rl_vi_ins_mode_str _rl_vi_cmd_mode_str
history_word_delimiters rl_completer_word_break_characters
history_search_delimiter_chars history_no_expand_chars _rl_emacs_mode_str
rl_filename_quote_characters rl_basic_word_break_characters _rl_isearch_terminators
custom_filename_quote_characters default_filename_quote_characters
the_current_working_directory the_printed_command_except_trap'''.split()
FIXED_KEYMAPS = ['emacs_standard_keymap', 'emacs_meta_keymap', 'emacs_ctlx_keymap',
                 'vi_movement_keymap', 'vi_insertion_keymap']
KEYMAP_ROOTS = ['_rl_keymap', 'rl_executing_keymap', 'rl_binding_keymap',
                '_rl_dispatching_keymap', 'vi_replace_map', 'emacs_std_cmd_xmap',
                'vi_movement_cmd_xmap', 'vi_insert_cmd_xmap']
SPECIAL_VARIABLES = {b'IFS', b'GLOBIGNORE', b'FIGNORE', b'HISTCONTROL', b'HISTIGNORE',
                     b'histchars', b'IGNOREOF', b'IGNOREEOF', b'ignoreeof',
                     b'COMP_WORDBREAKS', b'TZ', b'LANG', b'LC_ALL', b'LC_CTYPE',
                     b'LC_MESSAGES', b'LC_COLLATE', b'LC_NUMERIC', b'LC_TIME',
                     b'TEXTDOMAIN', b'TEXTDOMAINDIR'}


class UnsupportedState(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise UnsupportedState(message)


class NativeExporter(ShellExporter):
    def __init__(self, memory, logical_id, module_bases, layout=None):
        need(isinstance(logical_id, str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_.:/-]{0,159}', logical_id)
             and not logical_id.lower().startswith('0x'), 'Invalid logical process ID')
        self.metadata = layout or facts()
        self.modules = module_bases
        need(set(module_bases) == {'bash', 'readline'}, 'Both native module bases are required')
        flattened = {}
        for module in ['readline', 'bash']:
            for name, rows in self.metadata['symbols'][module].items():
                flattened[name] = {(int(rva) + module_bases[module], size) for rva, size in rows}
        super().__init__(logical_id, memory, 0, flattened, {}, self.metadata['layouts'])
        self.function_at = collections.defaultdict(list)
        for module, table in self.metadata['functions'].items():
            for name, rows in table.items():
                for offset in rows:
                    self.function_at[module_bases[module] + offset].append((module, name))
        self.derived = []

    def new(self, kind, pointer):
        need(len(self.objects) < MAX_OBJECTS, 'Bash semantic object bound exceeded')
        return super().new(kind, pointer)

    def sym(self, name):
        aliases = {'rl_history_search_pos': '_rl_history_search_pos',
                   'rl_history_search_len': '_rl_history_search_len',
                   'rl_history_search_flags': '_rl_history_search_flags'}
        return super().sym(aliases.get(name, name))

    def string(self, pointer, capacity=None, extent=None):
        if not pointer:
            need(capacity in (None, 0), 'NULL string with a capacity')
            return None
        text = self.cstring_data(pointer)
        used = len(text) + 1
        need(capacity is None or used <= capacity <= MAX_BYTES, 'Invalid string capacity')
        need(extent is None or 0 <= extent <= used,
             'String extent beyond terminator needs a separate semantic adapter')
        reference, fresh = self.new('bytes', pointer)
        obj = self.objects[reference]
        if not fresh:
            need(decoded(obj['storage']) == text + b'\0', 'Aliased source string changed during export')
        obj.update(storage=encoded(text + b'\0'), cstring_length=len(text),
                   capacity=max(used, capacity or 0, obj.get('capacity', 0)))
        return reference

    def function(self, pointer):
        if not pointer:
            return None
        candidates = self.function_at.get(pointer)
        need(candidates, 'Native callback is outside the known Bash/Readline function tables')
        modules = {module for module, _ in candidates}
        need(len(modules) == 1, 'Ambiguous native callback module')
        reference, fresh = self.new('function', pointer)
        if fresh:
            names = sorted({name for _, name in candidates})
            self.objects[reference].update(module=next(iter(modules)), symbols=names,
                                           target_binding='native-symbol')
        return reference

    def search(self, pointer):
        # The active search states are rejected before graph reading. A nonnull
        # inactive context may be stale/freed: do not dereference or reactivate it.
        if pointer:
            self.derived.append('inactive-readline-search-context')
        return None

    def environment(self, pointer, capacity=None):
        if not pointer:
            return None
        count = 0
        while self.mem.read(pointer + count * 8, 8) != bytes(8):
            count += 1
            need(count <= 65536, 'Environment vector exceeds bound')
        reference = self.vector(pointer, count, self.string, 'environment_vector', True)
        self.objects[reference]['allocation_capacity'] = max(
            count + 1, capacity or 0, self.objects[reference].get('allocation_capacity', 0))
        return reference

    def reject_readline_timeouts(self):
        # These are live deadline/continuation values, not ordinary settings.
        # Rebuilding Readline without its pending wait would lose an armed
        # timeout, so the first profile admits only the cleared native state.
        for name in ['timeout_duration', 'timeout_point']:
            address, size = self.sym(name)
            need(size == self.layouts['struct timeval']['size'] == 16,
                 'Readline timeout ABI differs')
            need(self.mem.read(address, size) == bytes(size),
                 'Armed/stale Readline timeout needs a separate continuation adapter')

    def admission(self, context):
        mode = context.get('mode', 'prompt')
        need(mode in ['prompt', 'foreground-child'], 'Unknown Bash continuation mode')
        need(context.get('source_frozen') is True, 'Source must be owned and frozen before export')
        self.reject_readline_timeouts()
        need(context.get('syscall') in ([0, 23, 270, 271] if mode == 'prompt' else [61]),
             'Source is not at the supported input/wait syscall')
        need(self.scalar('interactive') == self.scalar('interactive_shell') == 1,
             'Only native interactive Bash is supported')
        need(self.scalar('startup_state') == 1, 'A command-string/script startup needs another continuation adapter')
        zero = '''executing_builtin executing_command_builtin funcnest parse_and_execute_level
        running_trap sourcelevel subshell_environment subshell_level variable_context
        reading_shell_script loop_level interrupt_execution retain_fifos group_command_nesting
        sh_curopt sh_charindex macro_level executing_macro_index need_here_doc
        return_catch_flag breaking continuing'''.split()
        need(all(self.scalar(name) == 0 for name in zero),
             'Active shell script/function/trap/macro/getopts continuation is unsupported')
        need(self.pointer('shell_variables') == self.pointer('global_variables') != 0,
             'An active non-global variable context is unsupported')
        need(self.scalar('executing') == (mode == 'foreground-child') and
             self.scalar('waiting_for_child') == (mode == 'foreground-child'),
             'Bash execution state disagrees with the claimed continuation')
        need(self.scalar('rl_done') == (mode == 'foreground-child'),
             'Accepted-input state disagrees with continuation mode')
        state = self.scalar('rl_readline_state')
        unsupported = 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000 | 0x4000 | 0x8000 | 0x10000 | 0x20000 | 0x80000 | 0x100000 | 0x200000 | 0x800000 | 0x1000000
        need(not state & unsupported, 'Active Readline search/macro/completion/vi continuation is unsupported')
        if mode == 'prompt':
            need(state & 8 and not state & 0x2000000, 'Readline is not awaiting a new key')
            need(not context.get('children'), 'Prompt with active descendants is unsupported')
            need(self.scalar('parser_state') == 0 and
                 self.pointer('current_prompt_string') == self.pointer('ps1_prompt'),
                 'A secondary prompt/partially parsed shell command is unsupported')
            need(self.pointer('rl_line_buffer') == self.pointer('the_line'),
                 'Readline return-buffer alias is inconsistent')
        else:
            children = context.get('children', [])
            need(len(children) == 1 and children[0].get('application') == 'nano',
                 'The initial foreground-child adapter supports one native Nano child')
            need(self.pointer('current_prompt_string') == self.pointer('ps1_prompt') != 0,
                 'Foreground command was not accepted from the ordinary primary prompt')
            need(self.pointer('temporary_env') == 0, 'Foreground temporary-assignment scopes are unsupported')
        for name in ['_rl_kscxt', '_rl_callback_data', '_rl_callback_func', 'rl_linefunc', '_rl_command_to_execute']:
            need(self.pointer(name) == 0, 'Queued/callback Readline state is unsupported: ' + name)
        pending, size = self.sym('pending_traps')
        need(self.mem.read(pending, size) == bytes(size) and self.scalar('trapped_signal_received') == 0,
             'A pending shell trap cannot be moved across native continuations')
        modes, size = self.sym('sigmodes')
        need(not any(value & 0x10 for value in struct.unpack('<%dI' % (size // 4), self.mem.read(modes, size))),
             'A signal trap still has native in-progress bookkeeping')
        cp, _ = self.sym('sh_coproc')
        need(self.field(cp, 'Coproc', 'c_pid') == -1, 'Active coprocess is unsupported')
        cp_list, size = self.sym('coproc_list')
        need(self.mem.read(cp_list, size) == bytes(size), 'Coprocess list is not empty')
        return mode

    def config_tables(self):
        configs = {}
        for module, tables in self.metadata['config_tables'].items():
            base = self.modules[module]
            for table, spec in tables.items():
                rows = []
                for offset in range(0, spec['size'], spec['entry_size']):
                    raw = self.mem.read(base + spec['rva'] + offset, spec['entry_size'])
                    row = {f['name']: int.from_bytes(raw[f['offset']:f['offset'] + f['size']], 'little')
                           for f in spec['fields']}
                    if not row['name']:
                        break
                    row['name'] = chr(row['name']) if table == 'shell_flags' else self.cstring_data(row['name']).decode('ascii')
                    for name in ['value', 'variable']:
                        if name in row:
                            pointer = row[name]
                            row[name] = int.from_bytes(self.mem.read(pointer, 4), 'little', signed=True) if pointer else None
                    # Setter/getter addresses are native runtime implementation,
                    # not user configuration and not portable object references.
                    row.pop('set_func', None)
                    row.pop('get_func', None)
                    rows.append(row)
                configs[table] = rows
        return configs

    def builtin_table(self):
        pointer = self.pointer('shell_builtins')
        native, size = self.sym('static_shell_builtins')
        count = self.scalar('num_shell_builtins')
        stride = self.layouts['struct builtin']['size']
        need(pointer == native and 0 < count <= size // stride,
             'Dynamically loaded/replaced shell builtins require a separate adapter')
        rows = []
        for index in range(count):
            address = pointer + stride * index
            name = self.cstring_data(self.field(address, 'struct builtin', 'name'))
            need(name is not None, 'Unexpected builtin table terminator')
            need(self.field(address, 'struct builtin', 'handle') == 0,
                 'Dynamically loaded builtin handle is unsupported')
            rows.append({'name': encoded(name), 'function': self.function(self.field(address, 'struct builtin', 'function')),
                         'flags': self.field(address, 'struct builtin', 'flags')})
        return rows

    def trap_table(self):
        pointer, size = self.sym('trap_list')
        rows = []
        for number, value in enumerate(struct.unpack('<%dQ' % (size // 8), self.mem.read(pointer, size))):
            if value == 0:
                row = {'signal': number, 'disposition': 'default'}
            elif value == 1:
                row = {'signal': number, 'disposition': 'ignore'}
            elif any(name == 'initialize_traps' for _, name in self.function_at.get(value, [])):
                row = {'signal': number, 'disposition': 'default'}
            else:
                row = {'signal': number, 'disposition': 'command', 'command': encoded(self.cstring_data(value))}
            rows.append(row)
        return rows

    def extension(self):
        capacities = {'vi_insert_buffer': 'vi_insert_buffer_size',
                      'current_macro': 'current_macro_size',
                      'history_search_string': 'history_string_size'}
        strings = {}
        for name in STRING_ROOTS:
            pointer = self.pointer(name)
            strings[name] = self.string(pointer, self.scalar(capacities[name])
                                       if name in capacities and pointer else None)
        hooks = {}
        for module, rows in self.metadata['globals'].items():
            for row in rows:
                typ = row['type']
                if module == 'readline' and row['type_code'] == 1 and ('_func_t' in typ or typ.startswith('rl_') and 'func' in typ):
                    hooks[row['name']] = self.function(self.pointer(row['name']))
        return {
            'config_tables': self.config_tables(),
            'fixed_keymaps': {name: self.keymap(self.sym(name)[0]) for name in FIXED_KEYMAPS},
            'keymap_roots': {name: self.keymap(self.pointer(name)) for name in KEYMAP_ROOTS},
            'string_roots': strings, 'function_roots': hooks,
            'environment_roots': {name: self.environment(self.pointer(name), self.scalar('export_env_size') if name == 'export_env' else None)
                                  for name in ['export_env', 'shell_environment', 'environ']},
            'invalid_env': self.table(self.pointer('invalid_env'), 'variable'),
        }

    def native_tty(self):
        result = {}
        for name, typ in [('otio', 'struct termios'), ('_rl_tty_chars', '_RL_TTY_CHARS')]:
            address, size = self.sym(name)
            need(size == self.layouts[typ]['size'], 'Terminal ABI size differs')
            result[name] = {f['name']: (encoded(self.field(address, typ, f['name'])) if f['type_code'] == 2
                                      else self.field(address, typ, f['name'])) for f in self.layouts[typ]['fields']}
        return result

    def export_native(self, context):
        mode = self.admission(context)
        proc = super().export()
        proc.pop('source_namespace_pid')
        extension = self.extension()
        builtins = self.builtin_table()
        values = {name: self.scalar(name) for name in PERSISTENT_SCALARS}
        arrays = {}
        for name in ['sigmodes', 'ifs_cmap', 'ifs_firstc', 'pidstat_table']:
            address, size = self.sym(name)
            arrays[name] = encoded(self.mem.read(address, size))
        variables = {}
        for ref, obj in self.objects.items():
            if obj['kind'] == 'shell_variable':
                name = self.text(obj['fields']['name'])
                if name not in variables or not obj['fields']['attributes'] & 8:
                    variables[name] = ref
        locale = {}
        for name in [b'LANG', b'LC_ALL', b'LC_CTYPE', b'LC_COLLATE', b'LC_MESSAGES', b'LC_NUMERIC', b'LC_TIME']:
            ref = variables.get(name)
            if ref:
                obj = self.objects[ref]
                need(obj['value_type'] == 'string', 'Locale variable must be scalar')
                value = self.text(obj['fields']['value'])
                if value:
                    locale[name.decode()] = value.decode('ascii')
        need(set(locale) <= {'LANG'} and locale.get('LANG', 'C') in ['C', 'C.UTF-8', 'C.utf8', 'en_US.UTF-8'],
             'Additional locale category profiles need a separate native oracle')
        startup_locale = self.cstring_data(self.pointer('default_locale'))
        need(startup_locale in [b'C', b'C.UTF-8', b'C.utf8', b'en_US.UTF-8'],
             'Startup locale fallback needs a separate native oracle')
        address, size = self.sym('shellstart')
        need(size == 16, 'Native shellstart ABI differs')
        shellstart = {f['name']: self.field(address, 'struct timeval', f['name'])
                      for f in self.layouts['struct timeval']['fields']}
        state = {'adapter': ADAPTER, 'schema': 1, 'logical_id': self.pid, 'mode': mode,
                 'process': proc, 'extension': extension, 'persistent_scalars': values,
                 'integer_arrays': arrays, 'tty': self.native_tty(), 'shellstart': shellstart,
                 'builtins': builtins,
                 'traps': self.trap_table(),
                 'locale_environment': locale, 'source_elf_sha256': {m: v['sha256'] for m, v in ELFS.items()},
                 'startup_locale': startup_locale.decode('ascii'),
                 'runtime_rebuilt': sorted(set(self.derived + ['native-parser-stack', 'TLS', 'allocator', 'CPU-dispatch', 'display-caches'])),
                 'capabilities': {'history': True, 'history_undo': True, 'variables_arrays_functions': True,
                                  'aliases_completions': True, 'pending_line_undo': mode == 'prompt',
                                  'keymaps_kill_ring': True, 'foreground_nano': mode == 'foreground-child',
                                  'inactive_configured_traps': True, 'active_search': False, 'active_scripts': False},
                 'no_source_code_executed': True}
        state['foreground_job'] = None
        state['parent_control_scalars'] = None
        if mode == 'foreground-child':
            jobs = proc['shell_graph']['jobs']
            slots = self.objects[jobs['slots']]['items'] if jobs['slots'] else []
            occupied = [(index, reference) for index, reference in enumerate(slots) if reference]
            need(len(occupied) == 1 and occupied[0][0] == 0,
                 'Foreground parent currently requires one active job in slot zero')
            slot, job_ref = occupied[0]
            job = self.objects[job_ref]['fields']
            child_ref = job['pipe'];child = self.objects[child_ref]['fields']
            expected_child = context['children'][0]['pid']
            need(child['next'] == child_ref and child['pid'] == expected_child and child['running'] == 1
                 and child['status'] == 0 and job['state'] == 1 and job['pgrp'] == expected_child,
                 'Foreground job does not match the running native Nano child')
            need(all(job[name] is None for name in ['deferred', 'j_cleanup', 'cleanarg'])
                 , 'Foreground command has an unsupported deferred continuation')
            # DEBUG traps can leave currently_executing_command NULL; even a
            # nonnull simple-command pointer would not exclude an outer list.
            # This first continuation therefore proves a restricted complete
            # accepted line rather than trusting that transient native pointer.
            accepted = self.text(proc['readline']['line_buffer'])
            need(accepted is not None and all(value >= 32 or value == 9 for value in accepted),
                 'Foreground accepted line contains unsupported control/newline bytes')
            lexer = shlex.shlex(accepted.decode('latin1'), posix=True, punctuation_chars=';&|()<>{}')
            lexer.whitespace_split = True;lexer.commenters = '#'
            try:words = list(lexer)
            except ValueError as error:raise UnsupportedState('Foreground line is not a complete simple command') from error
            need(words and words[0] in ['nano', '/usr/bin/nano']
                 and all(not any(char in word for char in ';&|()<>{}`') for word in words),
                 'Foreground continuation requires one literal Nano command without list/pipeline/substitution syntax')
            first = words[0].encode('latin1')
            need(not any(obj['kind'] == 'alias' and self.text(obj['fields']['name']) == first
                         for obj in self.objects.values()), 'Foreground alias expansion needs a separate continuation proof')
            if values['history_expansion']:
                history_char = proc['history']['scalars']['history_expansion_char']
                need(not history_char or history_char not in accepted,
                     'Foreground history expansion could hide a command continuation')
            for name in ['j_lastmade', 'j_lastasync']:
                need(jobs[name] in [None, job_ref], 'Foreground parent retains another native active job pointer')
            state['foreground_job'] = {'slot': slot, 'child_pid': expected_child,
                                       'job_ref': job_ref, 'process_ref': child_ref,
                                       'continuation_proof': 'primary-literal-single-nano-command-v1'}
            state['parent_control_scalars'] = {name: self.scalar(name) for name in PARENT_SCALARS}
        return state

    def text(self, reference):
        if reference is None:
            return None
        obj = self.objects[reference]
        return decoded(obj['storage'])[:obj['cstring_length']]


def export_state(memory, logical_id, module_bases, *, context, layout=None):
    """Export from an already frozen owned source; caller proves ELF/identity."""
    if hasattr(memory, 'assert_owned'):
        memory.assert_owned()
    result = NativeExporter(memory, logical_id, module_bases, layout).export_native(context)
    if hasattr(memory, 'assert_owned'):
        memory.assert_owned()
    from .validate import validate_state
    validate_state(result)
    return result
