"""Bounded Nano9.3 main-editor semantic export and native reconstruction.

Transport contracts are deliberately small:
  source: memory.read(address,size), guard.assert_owned/assert_quiescent;
  target: assert_owned/assert_fresh, allocate(size), read/write, bias,
          bootstrap_witness(), resolve_syntax(name_bytes), redraw().
Only a target-side plan contains RVAs and allocation offsets. Never archive it.
"""
from collections import deque
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import stat
import struct

ADAPTER_ID = 'nano-9.3'
ELF_SHA256 = '6e4c1da52005cc20b4d2514382e7a5d416ec0fe3afc9d8d212de0454b12e6e0c'
CORE_TYPES = {'openfilestruct', 'linestruct', 'undostruct', 'groupstruct', 'stat'}
ROOTS = ('openfile', 'startfile', 'cutbuffer', 'searchtop', 'searchbot',
         'search_history', 'replacetop', 'replacebot', 'replace_history',
         'executetop', 'executebot', 'execute_history')
MAX_OBJECTS = 250000
MAX_STRING = 64 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_ARRAY = 1000000

# These globals hold fresh native resources or inactive scratch. Their user
# inputs (configuration, options, text) are separately preserved or witnessed.
NATIVE_GLOBALS = {
    'allfuncs', 'exitfunc', 'sclist', 'tailfunc', 'tailsc', 'syntaxes',
    'topwin', 'midwin', 'footwin', 'bardata', 'oldaction', 'newaction',
    'quotereg', 'search_regexp', 'quotestr', 'rcopts', 'menunames', 'menusymbols',
    'color_combo', 'defaults_allowed', 'have_palette', 'hues', 'interface_color_pair',
    'hilite_attribute', 'live_syntax', 'lastcolor', 'opensyntax', 'seen_color_command',
    'lineno', 'nanorc', 'custom_nanorc', 'indices', 'gray', 'level', 'on_a_vt',
    'editwincols', 'editwinrows', 'margin', 'digits', 'oldinterval',
    'latest_timestamp', 'filetime', 'regmatches', 'width', 'longest',
    'arguments', 'previous_macro', 'commandname', 'planted_shortcut',
    'text', 'start_of_body', 'end_of_intro', 'scouring', 'help_text', 'title',
    'lockprog', 'lockuser', 'key_buffer', 'nextcodes', 'capacity', 'macro_buffer',
    'puddle', 'depth', 'positions_register', 'list_of_completions', 'pletion_line',
    'filelist', 'prompt', 'plants_pointer', 'errors_head', 'errors_tail',
    'startup_problem', 'cutbottom', 'original_state', 'refresh_needed',
}
PRESERVED_STRINGS = {
    'alt_speller', 'answer', 'backup_dir', 'brackets', 'foretext', 'homedir',
    'last_search', 'matchbrackets', 'operating_dir', 'present_path', 'punct',
    'registername', 'statedir', 'syntaxstr', 'whitespace', 'word_chars',
}
ZERO_GATES = {
    'inhelp', 'have_compiled_regexp', 'list_length', 'recording',
    'waiting_codes', 'escapes', 'digit_count',
}
NULL_GATES = {
    'prompt', 'positions_register', 'list_of_completions', 'pletion_line',
    'filelist', 'plants_pointer', 'errors_head', 'errors_tail', 'startup_problem',
}
OPTION_LAYOUT_NAMES = {'editwincols', 'editwinrows', 'margin'}
TERMINFO_NAME = re.compile(r'^(?:alt|control|shift)(?:delete|down|end|home|insert|left|page|right|up|shift|alt|control)')


class NanoError(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise NanoError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def blob(data):
    return {'base64': base64.b64encode(data).decode(), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def unblob(value, *, cstring=False):
    need(isinstance(value, dict) and set(value) == {'base64', 'bytes', 'sha256'}, 'Invalid Nano byte string')
    need(type(value['bytes']) is int and 0 <= value['bytes'] <= MAX_STRING, 'Nano byte string exceeds bound')
    try:
        data = base64.b64decode(value['base64'], validate=True)
    except (ValueError, TypeError) as error:
        raise NanoError('Invalid Nano byte encoding') from error
    need(len(data) == value['bytes'] and hashlib.sha256(data).hexdigest() == value['sha256'], 'Nano byte checksum differs')
    need(not cstring or b'\0' not in data, 'Nano C string contains a terminator')
    return data


def load_layout():
    result = json.loads(Path(__file__).with_name('layout.json').read_text())
    need(result['elf_sha256'] == ELF_SHA256 and result['adapter_id'] == ADAPTER_ID, 'Nano layout profile differs')
    return result


def variable(layout, name):
    rows = {row['address']: row for row in layout['variables'].get(name, [])}
    if name == 'capacity' and len(rows) > 1:
        rows = {key: row for key, row in rows.items() if key == layout['objects']['capacity']['address']}
    need(len(rows) == 1, 'Missing or ambiguous Nano global: ' + name)
    return next(iter(rows.values()))


def global_policy(layout):
    """Every DWARF variable is assigned; unknown pointer kinds fail closed."""
    result = {}
    for name, rows in layout['variables'].items():
        if name in ROOTS:
            result[name] = 'typed-root'
        elif name == 'original_state':
            result[name] = 'portable-terminal'
        elif name == 'macro_buffer':
            result[name] = 'typed-array'
        elif name in NATIVE_GLOBALS or TERMINFO_NAME.match(name):
            result[name] = 'fresh-native'
        elif name in PRESERVED_STRINGS:
            result[name] = 'preserved'
        elif len({row['address'] for row in rows}) == 1 and rows[0]['kind'] in {'scalar', 'enum', 'array'}:
            result[name] = 'preserved'
        else:
            raise NanoError('Unclassified Nano global: ' + name)
    return result


class Reader:
    def __init__(self, memory, bias, layout):
        self.memory, self.bias, self.layout = memory, bias, layout
        self.ids, self.objects, self.queue = {}, {}, deque()
        self.bytes_read = 0
        self.functions = {}
        for name, entry in layout['functions'].items():
            self.functions.setdefault(entry['address'], []).append(name)

    def read(self, address, size):
        need(type(address) is int and address > 0 and type(size) is int and 0 <= size <= MAX_STRING,
             'Invalid Nano memory read')
        self.bytes_read += size
        need(self.bytes_read <= MAX_TOTAL, 'Nano export exceeds memory bound')
        data = bytes(self.memory.read(address, size))
        need(len(data) == size, 'Short Nano memory read')
        return data

    def integer(self, address, field):
        return int.from_bytes(self.read(address, field['size']), 'little', signed=field.get('signed', False))

    def number(self, name):
        field = variable(self.layout, name)
        return self.integer(self.bias + field['address'], field)

    def string(self, address):
        if not address:
            return None
        output = bytearray()
        while len(output) <= MAX_STRING:
            data = self.read(address + len(output), min(4096 - (address + len(output)) % 4096, 4096))
            end = data.find(b'\0')
            if end >= 0:
                output.extend(data[:end])
                return blob(bytes(output))
            output.extend(data)
        raise NanoError('Nano string exceeds bound')

    def ref(self, kind, address):
        if not address:
            return None
        key = kind, address
        if key not in self.ids:
            need(len(self.ids) < MAX_OBJECTS, 'Nano object graph exceeds bound')
            name = 'object-' + str(len(self.ids) + 1)
            self.ids[key] = name
            self.objects[name] = {'type': kind}
            self.queue.append(key)
        return {'ref': self.ids[key]}

    def value(self, address, field):
        kind = field['kind']
        if kind in {'scalar', 'enum'}:
            value = self.integer(address, field)
            if kind == 'enum':
                names = [name for name, number in field['values'].items() if number == value]
                need(len(names) == 1, 'Unknown Nano enum value')
                return {'enum': names[0]}
            return value
        if kind == 'array':
            item = field['element']
            need(field['size'] % item['size'] == 0, 'Invalid Nano fixed array')
            return [self.value(address + index * item['size'], item)
                    for index in range(field['size'] // item['size'])]
        if kind == 'struct':
            return {name: self.value(address + item['offset'], item)
                    for name, item in self.layout['types'][field['name']]['fields'].items()}
        need(kind == 'pointer', 'Unsupported Nano field kind')
        pointer = self.integer(address, field)
        if not pointer:
            return None
        target = field['target']
        if target in {'char', 'const char'}:
            return self.string(pointer)
        if target in CORE_TYPES:
            return self.ref(target, pointer)
        if target == 'syntaxtype':
            name = self.layout['types']['syntaxtype']['fields']['name']
            return {'syntax': self.string(self.integer(pointer + name['offset'], name))}
        if target == 'DW_TAG_subroutine_type':
            names = sorted(self.functions.get(pointer - self.bias, []))
            need(bool(names), 'Unknown Nano callback entry')
            return {'function': {'module': 'nano', 'symbols': names}}
        raise NanoError('Unsupported Nano pointer target: ' + target)

    def object(self, kind, address):
        fields = self.layout['types'][kind]['fields']
        result = {}
        for name, field in fields.items():
            where = address + field['offset']
            if kind == 'linestruct' and name == 'multidata':
                # Compiled-syntax match cache is reconstructed from text/config.
                result[name] = None
            elif kind == 'groupstruct' and name == 'indentations':
                low = self.integer(address + fields['top_line']['offset'], fields['top_line'])
                high = self.integer(address + fields['bottom_line']['offset'], fields['bottom_line'])
                length = high - low + 1
                need(0 <= length <= MAX_ARRAY, 'Invalid Nano indentation group')
                pointer = self.integer(where, field)
                need(pointer or not length, 'Missing Nano indentation array')
                result[name] = [self.string(int.from_bytes(self.read(pointer + index * 8, 8), 'little'))
                                for index in range(length)]
            else:
                result[name] = self.value(where, field)
        self.objects[self.ids[(kind, address)]]['fields'] = result

    def drain(self):
        while self.queue:
            self.object(*self.queue.popleft())

    def chain(self, root, kind, *, excluded=()):
        pointer = self.number(root)
        fields = self.layout['types'][kind]['fields']
        rows, seen = [], set()
        while pointer:
            need(pointer not in seen and len(seen) < MAX_OBJECTS, 'Nano registry cycle/bound')
            seen.add(pointer)
            row = {name: self.value(pointer + field['offset'], field)
                   for name, field in fields.items() if name != 'next' and name not in excluded}
            rows.append(row)
            pointer = self.integer(pointer + fields['next']['offset'], fields['next'])
        return rows

    def syntax_registry(self):
        pointer = self.number('syntaxes')
        fields = self.layout['types']['syntaxtype']['fields']
        colors = self.layout['types']['colortype']['fields']
        rows, seen = [], set()
        while pointer:
            need(pointer not in seen and len(seen) < 10000, 'Nano syntax registry cycle/bound')
            seen.add(pointer)
            row = {name: self.value(pointer + fields[name]['offset'], fields[name])
                   for name in ['name', 'comment', 'formatter', 'linter', 'tabstring']}
            color = self.integer(pointer + fields['color']['offset'], fields['color'])
            matches, visited = [], set()
            while color:
                need(color not in visited and len(visited) < 100000, 'Nano color-rule cycle/bound')
                visited.add(color)
                end = self.integer(color + colors['end']['offset'], colors['end'])
                matches.append({**{name: self.integer(color + colors[name]['offset'], colors[name])
                                   for name in ['fg', 'bg', 'attributes']},
                                'start': bool(self.integer(color + colors['start']['offset'], colors['start'])),
                                'end': bool(end),
                                'id': self.integer(color + colors['id']['offset'], colors['id']) if end else None})
                color = self.integer(color + colors['next']['offset'], colors['next'])
            row['colors'] = matches
            rows.append(row)
            pointer = self.integer(pointer + fields['next']['offset'], fields['next'])
        return rows


def _guard(guard, *, fresh=False):
    need(getattr(guard, 'exe_sha256', None) == ELF_SHA256, 'Unqualified Nano executable')
    guard.assert_owned()
    (guard.assert_fresh if fresh else guard.assert_quiescent)()
    if not fresh:
        need(callable(getattr(guard, 'assert_boundary', None)), 'Nano source requires an independent main-input boundary certificate')
        guard.assert_boundary('nano-main-input')


def _configuration(context):
    configuration = copy.deepcopy(context['configuration'])
    need(set(configuration) == {'mode', 'files', 'startup_verified', 'quote_pattern'}, 'Invalid Nano configuration provenance')
    need(configuration['mode'] in {'ignore', 'captured'} and configuration['startup_verified'] is True,
         'Nano configuration needs verified startup provenance')
    need(isinstance(configuration['files'], list) and len(configuration['files']) <= 4096,
         'Nano configuration file bound exceeded')
    total = 0
    for item in configuration['files']:
        need(set(item) == {'logical_path', 'data'}, 'Invalid Nano configuration entry')
        unblob(item['logical_path'], cstring=True)
        total += len(unblob(item['data']))
    need(total <= MAX_STRING, 'Nano configuration bytes exceed bound')
    need(configuration['mode'] != 'ignore' or not configuration['files'], 'Ignored configuration cannot contain files')
    unblob(configuration['quote_pattern'], cstring=True)
    return configuration


def bootstrap_witness(memory, bias, locale):
    """Read only target-owned configuration resources for a matching bootstrap."""
    reader = Reader(memory, bias, load_layout())
    layout = reader.layout
    return {'locale': locale,
            'geometry': {name: reader.number(name) for name in sorted(OPTION_LAYOUT_NAMES)},
            'flags': reader.value(bias + variable(layout, 'flags')['address'], variable(layout, 'flags')),
            'using_utf8': reader.number('using_utf8'),
            'shortcuts': reader.chain('sclist', 'keystruct', excluded={'keycode'}),
            'functions': reader.chain('allfuncs', 'funcstruct'),
            'syntaxes': reader.syntax_registry()}


def required_files(memory, bias, guard):
    """Discover logical file dependencies, including explicitly unsupported logs."""
    _guard(guard)
    reader = Reader(memory, bias, load_layout())
    field = variable(reader.layout, 'flags')
    words = reader.value(bias + field['address'], field)
    bits = sum(word << (index * 32) for index, word in enumerate(words))
    active = {name for index, name in enumerate(reader.layout['option_names']) if bits & (1 << index)}
    file = reader.number('openfile')
    need(file > 0, 'Nano has no active buffer')
    filename = reader.layout['types']['openfilestruct']['fields']['filename']
    result = [{'role': 'active_buffer', 'path': reader.value(file + filename['offset'], filename), 'supported': True}]
    if 'HISTORYLOG' in active:
        state_dir = reader.string(reader.number('statedir'))
        need(state_dir is not None, 'Nano history logging has no state directory')
        result.append({'role': 'search_replace_execute_history',
                       'path': blob(unblob(state_dir, cstring=True) + b'search_history'), 'supported': False})
    if 'POSITIONLOG' in active:
        position_file = reader.string(reader.number('registername'))
        need(position_file is not None, 'Nano position logging has no register filename')
        result.append({'role': 'file_position_history', 'path': position_file, 'supported': False})
    _guard(guard)
    return result


def export_state(memory, bias, guard, context):
    """Read a frozen owned source. context includes verified config/file facts."""
    _guard(guard)
    layout = load_layout()
    reader = Reader(memory, bias, layout)
    need(reader.number('currmenu') == 1, 'Nano is not in its main editor')
    for name in ZERO_GATES:
        need(reader.number(name) == 0, 'Unsupported active Nano subsystem: ' + name)
    for name in NULL_GATES:
        need(reader.number(name) == 0, 'Unsupported Nano pointer subsystem: ' + name)
    need(reader.number('pid_of_command') <= 0, 'Nano external tool is active')
    need(reader.number('pid_of_sender') <= 0, 'Nano command sender is active')
    for row in layout['variables']['depth']:
        need(reader.integer(bias + row['address'], row) == 0, 'Nano contains an incomplete input byte sequence')
    configuration = _configuration(context)
    roots = {name: reader.value(bias + variable(layout, name)['address'], variable(layout, name)) for name in ROOTS}
    policy = global_policy(layout)
    globals_ = {name: reader.value(bias + variable(layout, name)['address'], variable(layout, name))
                for name, action in policy.items() if action == 'preserved'}
    macro_length = reader.number('macro_length')
    need(0 <= macro_length <= MAX_ARRAY, 'Nano macro length exceeds bound')
    macro = reader.number('macro_buffer')
    need(macro or not macro_length, 'Nano recorded macro storage is absent')
    codes = list(struct.unpack('<' + 'i' * macro_length, reader.read(macro, macro_length * 4))) if macro_length else []
    reader.drain()
    main = reader.objects[roots['openfile']['ref']]['fields'] if roots['openfile'] else None
    need(main is not None and main['filename'] is not None and bool(unblob(main['filename'], cstring=True)),
         'Nano requires a named buffer')
    need(main['lock_filename'] is None, 'Active Nano lock files need a separate resource adapter')
    file_record = copy.deepcopy(context['backing_file'])
    need(main['filename'] == file_record['filename'], 'Nano filename differs from verified backing file')
    unblob(file_record['path'], cstring=True)
    data = unblob(file_record['data'])
    need(stat.S_ISREG(file_record['mode']) and len(data) == file_record['bytes'], 'Nano backing file is not a regular file')
    need(main['statinfo'] is not None, 'Nano has no existing backing-file stat cache')
    cached = reader.objects[main['statinfo']['ref']]['fields']
    need(cached['st_nlink'] == file_record['stat_fields']['st_nlink'] == 1,
         'Nano backing hard links require another resource profile')
    for old, new in [('st_dev', 'dev'), ('st_ino', 'ino'), ('st_mode', 'mode'),
                     ('st_uid', 'uid'), ('st_gid', 'gid'), ('st_size', 'bytes')]:
        need(cached[old] == file_record[new], 'Nano backing file changed outside editor: ' + new)
    need(cached['st_mtim']['tv_sec'] * 1000000000 + cached['st_mtim']['tv_nsec'] == file_record['mtime_ns'],
         'Nano cached file mtime is stale')
    logical_stat = {key: file_record[key] for key in ['mode', 'uid', 'gid', 'bytes', 'mtime_ns']}
    for node in reader.objects.values():
        if node['type'] == 'stat':
            need(node['fields'] == cached, 'Multiple distinct Nano file caches are not supported')
            node['fields'] = dict(logical_stat)
    file_record = {key: file_record[key] for key in ['filename', 'path', 'data', 'mode', 'uid', 'gid', 'bytes', 'mtime_ns']}
    state = {'schema': 1, 'adapter': ADAPTER_ID, 'roots': roots, 'objects': reader.objects,
             'globals': globals_, 'input': {'pending_codes': [], 'macro': codes},
             'terminal': reader.value(bias + variable(layout, 'original_state')['address'], variable(layout, 'original_state')),
             'configuration': configuration, 'backing_file': file_record,
             'bootstrap': bootstrap_witness(memory, bias, context['locale']),
             'coverage': {'global_policy': policy, 'source_addresses_serialized': False,
                          'compiled_regex_copied': False, 'ncurses_copied': False,
                          'input_boundary': 'main-editor-read', 'speed_encoding': 'numeric_baud'}}
    validate(state)
    _guard(guard)
    return state


def _value_check(value, field, objects, layout, context):
    kind = field['kind']
    if kind == 'scalar':
        need(type(value) is int, 'Nano scalar type differs: ' + context)
        bits = field['size'] * 8
        low = -(1 << (bits - 1)) if field.get('signed') else 0
        high = (1 << (bits - (1 if field.get('signed') else 0))) - 1
        need(low <= value <= high, 'Nano scalar range differs: ' + context)
        if field.get('name') == 'bool':
            need(value in {0, 1}, 'Nano boolean is invalid')
    elif kind == 'enum':
        need(isinstance(value, dict) and set(value) == {'enum'} and value['enum'] in field['values'],
             'Nano enum differs: ' + context)
    elif kind == 'array':
        need(isinstance(value, list) and len(value) * field['element']['size'] == field['size'], 'Nano array length differs')
        for item in value:
            _value_check(item, field['element'], objects, layout, context)
    elif kind == 'struct':
        fields = layout['types'][field['name']]['fields']
        need(isinstance(value, dict) and set(value) == set(fields), 'Nano inline structure differs')
        for name, item in value.items():
            _value_check(item, fields[name], objects, layout, context + '.' + name)
    elif kind == 'pointer':
        if value is None:
            return
        target = field['target']
        if target in {'char', 'const char'}:
            unblob(value, cstring=True)
        elif target in CORE_TYPES:
            need(isinstance(value, dict) and set(value) == {'ref'} and value['ref'] in objects,
                 'Missing Nano object reference')
            need(objects[value['ref']]['type'] == target, 'Nano reference type mismatch')
        elif target == 'syntaxtype':
            need(isinstance(value, dict) and set(value) == {'syntax'}, 'Invalid Nano syntax reference')
            unblob(value['syntax'], cstring=True)
        elif target == 'DW_TAG_subroutine_type':
            need(isinstance(value, dict) and set(value) == {'function'}, 'Invalid Nano callback')
            function = value['function']
            need(set(function) == {'module', 'symbols'} and function['module'] == 'nano' and
                 isinstance(function['symbols'], list) and function['symbols'] and
                 all(name in layout['functions'] for name in function['symbols']), 'Unknown Nano callback symbol')
        else:
            raise NanoError('Unsupported portable Nano pointer field: ' + context)
    else:
        raise NanoError('Unknown Nano field kind')


def validate(state):
    need(isinstance(state, dict) and set(state) == {'schema', 'adapter', 'roots', 'objects', 'globals',
         'input', 'terminal', 'configuration', 'backing_file', 'bootstrap', 'coverage'}, 'Nano state fields differ')
    need(state['schema'] == 1 and state['adapter'] == ADAPTER_ID, 'Unsupported Nano semantic schema/profile')
    layout = load_layout()
    objects = state['objects']
    need(isinstance(objects, dict) and 1 <= len(objects) <= MAX_OBJECTS, 'Invalid Nano object count')
    need(set(state['roots']) == set(ROOTS), 'Nano roots differ')
    for name, value in state['roots'].items():
        _value_check(value, variable(layout, name), objects, layout, name)
    for key, node in objects.items():
        need(re.fullmatch(r'object-[1-9][0-9]*', key) is not None and set(node) == {'type', 'fields'}, 'Invalid Nano object ID')
        kind = node['type']
        need(kind in CORE_TYPES, 'Unsupported Nano graph type')
        fields = node['fields']
        if kind == 'stat':
            need(set(fields) == {'mode', 'uid', 'gid', 'bytes', 'mtime_ns'} and
                 all(type(item) is int and item >= 0 for item in fields.values()), 'Invalid portable Nano stat data')
            continue
        expected = layout['types'][kind]['fields']
        need(set(fields) == set(expected), 'Nano object field coverage differs')
        for name, value in fields.items():
            if kind == 'linestruct' and name == 'multidata':
                need(value is None, 'Compiled syntax line cache is not portable')
            elif kind == 'groupstruct' and name == 'indentations':
                need(isinstance(value, list) and len(value) == fields['bottom_line'] - fields['top_line'] + 1 and
                     len(value) <= MAX_ARRAY, 'Nano indentation count differs')
                for item in value:
                    if item is not None:
                        unblob(item, cstring=True)
            else:
                _value_check(value, expected[name], objects, layout, kind + '.' + name)
    need(state['roots']['openfile'] is not None and state['roots']['openfile'] == state['roots']['startfile'],
         'Nano must have exactly one main buffer')
    reference = state['roots']['openfile']
    main = objects[reference['ref']]['fields']
    need(main['next'] == reference and main['prev'] == reference, 'Multiple Nano buffers are not supported')
    need(main['filename'] and unblob(main['filename'], cstring=True) and main['lock_filename'] is None,
         'Nano requires a named unlocked buffer')
    cursor, previous, lines = main['filetop'], None, []
    while cursor:
        need(cursor['ref'] not in lines, 'Nano file line cycle')
        lines.append(cursor['ref'])
        line = objects[cursor['ref']]['fields']
        need(line['prev'] == previous and line['data'] is not None, 'Nano file line links/data differ')
        previous, cursor = cursor, line['next']
    need(lines and previous == main['filebot'], 'Nano file tail differs')
    need(all(objects[key]['fields']['lineno'] == index for index, key in enumerate(lines, 1)),
         'Nano file line numbering differs')
    for name in ['current', 'edittop', 'mark', 'spillage_line']:
        need(main[name] is None or main[name]['ref'] in lines, 'Nano buffer cursor/mark lies outside file')
    need(main['current'] is not None and main['edittop'] is not None, 'Nano current/edit-top missing')
    current = unblob(objects[main['current']['ref']]['fields']['data'], cstring=True)
    need(main['current_x'] <= len(current), 'Nano cursor exceeds line bytes')
    if main['mark']:
        need(main['mark_x'] <= len(unblob(objects[main['mark']['ref']]['fields']['data'], cstring=True)), 'Nano mark exceeds line')
    policy = global_policy(layout)
    expected_globals = {name for name, action in policy.items() if action == 'preserved'}
    need(set(state['globals']) == expected_globals, 'Nano preserved-global coverage differs')
    for name, value in state['globals'].items():
        _value_check(value, variable(layout, name), objects, layout, name)
    need(state['globals']['currmenu'] == 1 and state['globals']['we_are_running'] == 1,
         'Nano state is not a running main editor')
    need(0 < state['globals']['tabsize'] <= 10000, 'Invalid Nano tab width')
    bits = sum(word << (index * 32) for index, word in enumerate(state['globals']['flags']))
    need(bits >> len(layout['option_names']) == 0 and not bits & 1, 'Unknown/reserved Nano option flags')
    for flag in ['HISTORYLOG', 'POSITIONLOG']:
        need(not bits & (1 << layout['option_names'].index(flag)),
             'Nano ' + flag + ' needs a persistent-history resource adapter')
    for name in ZERO_GATES:
        need(state['globals'][name] == 0, 'Unsupported active Nano state: ' + name)
    need(state['globals']['pid_of_command'] <= 0 and state['globals']['pid_of_sender'] <= 0,
         'Nano external process state is unsupported')
    # Every chain used by the importer must terminate before allocation starts.
    for kind in ['linestruct', 'undostruct', 'groupstruct']:
        checked = set()
        for key, node in objects.items():
            if node['type'] != kind or key in checked:
                continue
            seen, current = set(), key
            while current is not None and current not in checked:
                need(current not in seen, 'Nano ' + kind + ' next-chain cycle')
                seen.add(current)
                next_ = objects[current]['fields']['next']
                current = next_['ref'] if next_ else None
            checked.update(seen)
    undo, undo_ids = main['undotop'], set()
    while undo:
        undo_ids.add(undo['ref'])
        undo = objects[undo['ref']]['fields']['next']
    for name in ['current_undo', 'last_saved']:
        need(main[name] is None or main[name]['ref'] in undo_ids, 'Nano undo cursor is outside undo chain')
    need(set(state['input']) == {'pending_codes', 'macro'} and state['input']['pending_codes'] == [],
         'Pending Nano decoder input is not supported')
    macro = state['input']['macro']
    need(isinstance(macro, list) and len(macro) <= MAX_ARRAY and
         all(type(value) is int and -(1 << 31) <= value < (1 << 31) for value in macro), 'Invalid Nano macro')
    need(state['globals']['macro_length'] == len(macro), 'Nano macro length differs')
    _value_check(state['terminal'], variable(layout, 'original_state'), objects, layout, 'original_state')
    _configuration({'configuration': state['configuration']})
    file = state['backing_file']
    need(set(file) == {'filename', 'path', 'data', 'mode', 'uid', 'gid', 'bytes', 'mtime_ns'}, 'Nano backing file fields differ')
    need(file['filename'] == main['filename'] and len(unblob(file['data'])) == file['bytes'] and
         stat.S_ISREG(file['mode']), 'Nano backing file bytes/mode differ')
    unblob(file['path'], cstring=True)
    need(main['statinfo'] is not None and objects[main['statinfo']['ref']]['fields'] ==
         {key: file[key] for key in ['mode', 'uid', 'gid', 'bytes', 'mtime_ns']}, 'Nano stat/file semantic mismatch')
    boot = state['bootstrap']
    need(set(boot) == {'locale', 'geometry', 'flags', 'using_utf8', 'shortcuts', 'functions', 'syntaxes'},
         'Nano bootstrap witness fields differ')
    need(isinstance(boot['locale'], str) and 0 < len(boot['locale']) <= 256 and '\0' not in boot['locale'], 'Invalid Nano locale')
    need(set(boot['geometry']) == OPTION_LAYOUT_NAMES and all(type(v) is int and 0 <= v <= 10000 for v in boot['geometry'].values()),
         'Invalid Nano bootstrap geometry')
    need(boot['flags'] == state['globals']['flags'] and boot['using_utf8'] == state['globals']['using_utf8'],
         'Nano options/bootstrap witness mismatch')
    # Callback registries are declarative witnesses, never callable addresses.
    for category, kind, excluded in [('shortcuts', 'keystruct', {'next', 'keycode'}),
                                      ('functions', 'funcstruct', {'next'})]:
        rows = boot[category]
        need(isinstance(rows, list) and len(rows) <= 10000, 'Invalid Nano native registry bound')
        fields = {k: v for k, v in layout['types'][kind]['fields'].items() if k not in excluded}
        for row in rows:
            need(set(row) == set(fields), 'Nano registry field coverage differs')
            for name, value in row.items():
                _value_check(value, fields[name], objects, layout, kind + '.' + name)
    need(isinstance(boot['syntaxes'], list) and len(boot['syntaxes']) <= 10000, 'Nano syntax registry bound')
    syntax_names = []
    for row in boot['syntaxes']:
        need(set(row) == {'name', 'comment', 'formatter', 'linter', 'tabstring', 'colors'}, 'Nano syntax witness differs')
        syntax_names.append(unblob(row['name'], cstring=True))
        for name in ['comment', 'formatter', 'linter', 'tabstring']:
            if row[name] is not None:
                unblob(row[name], cstring=True)
        need(isinstance(row['colors'], list) and len(row['colors']) <= 100000, 'Nano color witness bound')
        for color in row['colors']:
            need(set(color) == {'fg', 'bg', 'attributes', 'start', 'end', 'id'} and
                 all(type(color[n]) is int for n in ['fg', 'bg', 'attributes']) and
                 type(color['start']) is bool and type(color['end']) is bool and
                 (type(color['id']) is int if color['end'] else color['id'] is None), 'Nano color witness differs')
    need(len(syntax_names) == len(set(syntax_names)), 'Duplicate Nano syntax name')
    if main['syntax']:
        need(unblob(main['syntax']['syntax'], cstring=True) in syntax_names, 'Active Nano syntax is absent')
    need(not syntax_names or state['configuration']['mode'] == 'captured', 'Nano syntax needs captured configuration')
    coverage = state['coverage']
    need(coverage == {'global_policy': policy, 'source_addresses_serialized': False,
                      'compiled_regex_copied': False, 'ncurses_copied': False,
                      'input_boundary': 'main-editor-read', 'speed_encoding': 'numeric_baud'}, 'Nano coverage declaration differs')
    need(len(canonical(state)) <= MAX_TOTAL, 'Nano semantic document exceeds total bound')
    return {'status': 'NANO_SEMANTIC_STATE_VALID', 'objects': len(objects), 'lines': len(lines),
            'buffer_bytes': sum(len(unblob(objects[key]['fields']['data'])) for key in lines),
            'preserved_globals': len(expected_globals)}


def semantic_digest(state):
    validate(state)
    return hashlib.sha256(canonical(state)).hexdigest()


class NativePlan:
    """Ephemeral target-ABI blocks. This is intentionally not a portable schema."""
    def __init__(self, state, file_stat):
        validate(state)
        self.layout = load_layout()
        self.blocks, self.relocations, self.globals, self.syntaxes = {}, [], {}, {}
        self.serial = 0
        self.state_digest = semantic_digest(state)
        self.witness = copy.deepcopy(state['bootstrap'])
        self.state = state
        for key, node in state['objects'].items():
            self.blocks[key] = bytearray(self.layout['types'][node['type']]['size'])
        for key, node in state['objects'].items():
            values = dict(file_stat) if node['type'] == 'stat' else node['fields']
            if node['type'] == 'stat':
                # These named ABI padding members carry no file semantics.
                values.setdefault('__pad0', 0)
                values.setdefault('__glibc_reserved', [0, 0, 0])
            for name, field in self.layout['types'][node['type']]['fields'].items():
                need(name in values, 'Target native stat/layout field absent: ' + name)
                value = values[name]
                if node['type'] == 'groupstruct' and name == 'indentations':
                    block = self.allocate(8 * len(value))
                    for index, item in enumerate(value):
                        self.write(block, index * 8, {'kind': 'pointer', 'target': 'char', 'size': 8}, item)
                    self.relocations.append((key, field['offset'], block))
                else:
                    self.write(key, field['offset'], field, value)
        for name, value in {**state['roots'], **state['globals'], 'original_state': state['terminal']}.items():
            self.global_(name, value)
        self.global_('refresh_needed', 1)
        # cutbottom is a derived tail, never a stale source address.
        tail = state['roots']['cutbuffer']
        while tail and state['objects'][tail['ref']]['fields']['next']:
            tail = state['objects'][tail['ref']]['fields']['next']
        self.global_('cutbottom', tail)
        self.global_('waiting_codes', 0)
        macro = state['input']['macro']
        block = self.allocate(max(1, len(macro) * 4)) if macro else None
        if block:
            self.blocks[block][:] = struct.pack('<' + 'i' * len(macro), *macro)
        self.global_block('macro_buffer', block)

    def allocate(self, size):
        self.serial += 1
        name = 'native-allocation-' + str(self.serial)
        self.blocks[name] = bytearray(max(1, size))
        return name

    def global_(self, name, value):
        field = variable(self.layout, name)
        key = 'global-' + name
        self.blocks[key] = bytearray(field['size'])
        self.globals[key] = field['address']
        self.write(key, 0, field, value)

    def global_block(self, name, block):
        self.global_(name, None)
        if block:
            self.relocations.append(('global-' + name, 0, block))

    def write(self, block, offset, field, value):
        kind = field['kind']
        if kind in {'scalar', 'enum'}:
            number = field['values'][value['enum']] if kind == 'enum' else value
            self.blocks[block][offset:offset + field['size']] = number.to_bytes(field['size'], 'little', signed=field.get('signed', False))
        elif kind == 'array':
            for index, item in enumerate(value):
                self.write(block, offset + index * field['element']['size'], field['element'], item)
        elif kind == 'struct':
            for name, item in value.items():
                nested = self.layout['types'][field['name']]['fields'][name]
                self.write(block, offset + nested['offset'], nested, item)
        elif kind == 'pointer':
            if value is None:
                return
            if 'ref' in value:
                target = value['ref']
            elif 'syntax' in value:
                target = 'native-syntax-' + value['syntax']['sha256']
                self.syntaxes[target] = unblob(value['syntax'], cstring=True)
            else:
                raw = unblob(value, cstring=True) + b'\0'
                target = self.allocate(len(raw))
                self.blocks[target][:] = raw
            self.relocations.append((block, offset, target))
        else:
            raise NanoError('Unsupported target Nano field kind')


def build_plan(state, target_context):
    """Validate current target backing file and produce a target-only plan."""
    validate(state)
    need(_configuration(target_context) == state['configuration'],
         'Target Nano startup configuration/quote provenance differs')
    file = target_context['backing_file']
    source = state['backing_file']
    for key in ['filename', 'path', 'data', 'mode', 'uid', 'gid', 'bytes', 'mtime_ns']:
        need(file[key] == source[key], 'Target Nano backing file differs: ' + key)
    need(target_context['speed_encoding'] == 'numeric_baud', 'Target termios ABI differs')
    file_stat = file['stat_fields']
    need(file_stat['st_nlink'] == 1, 'Target Nano backing file has hard links')
    for old, new in [('st_mode', 'mode'), ('st_uid', 'uid'), ('st_gid', 'gid'), ('st_size', 'bytes')]:
        need(file_stat[old] == file[new], 'Target Nano stat fingerprint differs')
    need(file_stat['st_mtim']['tv_sec'] * 1000000000 + file_stat['st_mtim']['tv_nsec'] == file['mtime_ns'],
         'Target Nano file mtime differs')
    return NativePlan(state, file_stat)


def apply_plan(plan, target):
    """Hydrate a fresh owned Nano through a caller-controlled native transport."""
    _guard(target, fresh=True)
    target.mark_import_started()
    need(target.bootstrap_witness() == plan.witness, 'Fresh Nano bootstrap/configuration/geometry differs')
    addresses = {name: target.resolve_syntax(value) for name, value in plan.syntaxes.items()}
    need(all(type(value) is int and value > 0 for value in addresses.values()), 'Native Nano syntax resolver failed')
    for name, data in plan.blocks.items():
        addresses[name] = target.bias + plan.globals[name] if name in plan.globals else target.allocate(len(data))
        need(type(addresses[name]) is int and addresses[name] > 0, 'Native Nano allocation failed')
    blocks = {name: bytearray(value) for name, value in plan.blocks.items()}
    for name, offset, destination in plan.relocations:
        struct.pack_into('<Q', blocks[name], offset, addresses[destination])
    # The new graph is complete before any global root is published.
    for globals_pass in [False, True]:
        for name, data in blocks.items():
            if (name in plan.globals) == globals_pass:
                target.write(addresses[name], bytes(data))
                need(bytes(target.read(addresses[name], len(data))) == bytes(data), 'Native Nano allocation readback differs')
    target.redraw()
    # draw_all_subwindows runs outside the saved input loop. In addition
    # to changing NUL presentation, nano's display_string updates its current
    # row bounds and wrapping flags while drawing the title and bottom bars.
    # Restore these scalars before resuming the blocked editor.
    for name in ('as_an_at', 'from_x', 'till_x', 'has_more', 'is_shorter', 'sequel_column'):
        key = 'global-' + name
        saved = bytes(blocks[key])
        target.write(addresses[key], saved)
        need(bytes(target.read(addresses[key], len(saved))) == saved,
             'Nano post-redraw input presentation state differs: ' + name)
    target.assert_owned()
    return {'status': 'NANO_NATIVE_GRAPH_IMPORTED', 'allocations': len(blocks) - len(plan.globals),
            'global_writes': len(plan.globals), 'source_addresses_used': False,
            'source_state_sha256': plan.state_digest, 'independent_semantic_readback_required': True}
