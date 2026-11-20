"""Structural validation before creating or changing any target tmux object."""
import re
import json
from pathlib import Path
from .memory import require, TmuxStateError
from .state import SCHEMA, unblob, decode_cells, command_text

ID = re.compile(r'[a-z][a-z0-9_.-]*:[A-Za-z0-9_.:-]{1,120}\Z')
INTEGER_FIELDS = {
    'session': {'native_id', 'flags', 'attached', 'statusat', 'statuslines'},
    'window': {'native_id', 'sx', 'sy', 'manual_sx', 'manual_sy', 'xpixel', 'ypixel', 'new_sx', 'new_sy',
               'new_xpixel', 'new_ypixel', 'lastlayout', 'flags', 'sb', 'sb_pos', 'last_new_pane_x', 'last_new_pane_y'},
    'pane': {'native_id', 'active_point', 'sx', 'sy', 'xoff', 'yoff', 'flags', 'status', 'base_offset', 'searchregex',
             'border_gc_set', 'active_border_gc_set', 'cached_dim', 'cached_active_dim', 'last_theme', 'control_bg',
             'control_fg', 'prompt_cx', 'output_generation', 'last_output_time', 'last_prompt_time', 'cmd_start_time',
             'cmd_end_time', 'cmd_status', 'sb_slider_y', 'sb_slider_h', 'sb_auto_visible', 'sb_auto_hover'},
    'screen': {'cx', 'cy', 'cstyle', 'default_cstyle', 'ccolour', 'default_ccolour', 'rupper', 'rlower', 'mode',
               'default_mode', 'saved_cx', 'saved_cy', 'saved_flags'},
}
_PROFILE = json.loads(Path(__file__).with_name('profile38.json').read_text())


def typed_integer(value, typ, field):
    entry = _PROFILE['types'][typ]['fields'][field]
    unsigned = ('unsigned' in entry['type'] or entry['type'].startswith(('u_', 'uint')) or
                entry['type'] in ['size_t', 'key_code', 'utf8_char'])
    bits = entry['size'] * 8
    integer(value, 0 if unsigned else -(1 << (bits - 1)), (1 << bits) - 1 if unsigned else (1 << (bits - 1)) - 1)
    if entry['kind'] == 'enum':
        require(value in entry['values'].values(), 'Unknown enum value')


def integer(value, minimum=-(1 << 63), maximum=(1 << 64) - 1):
    require(type(value) is int and minimum <= value <= maximum, 'Integer is outside the semantic field bound')
    return value


def byte_value(value, *, nullable=True, cstring=False, limit=16 * 1024 * 1024):
    data = unblob(value, limit)
    require(nullable or data is not None, 'Required byte value is null')
    require(not cstring or data is None or b'\0' not in data, 'CString contains NUL')
    return data


def timeval(value):
    require(isinstance(value, dict) and set(value) == {'tv_sec', 'tv_usec'}, 'Unknown timeval field')
    integer(value['tv_sec'], -(1 << 63), (1 << 63) - 1)
    integer(value['tv_usec'], 0, 999999)


def cell(value):
    require(set(value) == {'attr', 'flags', 'fg', 'bg', 'us', 'data', 'have', 'width', 'link'}, 'Invalid inline cell fields')
    data = byte_value(value['data'], nullable=False, limit=32)
    integer(value['attr'], 0, 65535); integer(value['flags'], 0, 255)
    integer(value['width'], 0, 255); integer(value['have'], 0, 32)
    for field in ['fg', 'bg', 'us']:
        integer(value[field], -(1 << 31), (1 << 31) - 1)
    require(value['link'] == 0, 'Hyperlinks are not implemented')
    return data


def validate_key(value):
    require(isinstance(value, dict), 'Key is not a semantic object')
    kind = value.get('kind')
    fields = {'kind', 'modifiers', 'flags'} | ({'code'} if kind == 'code' else {'data', 'width'} if kind == 'unicode' else {'data'})
    require(kind in ['code', 'unicode', 'literal'] and set(value) == fields, 'Unknown semantic key kind/field')
    integer(value['modifiers'], 0, (1 << 56) - 1); integer(value['flags'], 0, (1 << 56) - 1)
    require(value['modifiers'] & ~(0x70 << 40) == 0 and value['flags'] & ~(0x7f << 48) == 0,
            'Unknown key modifier/flag')
    if kind == 'code':
        require(not value['flags'] & (1 << 48), 'Literal key must use its explicit byte representation')
        integer(value['code'], 0, (1 << 40) - 1)
        require(value['code'] <= 127 or value['code'] >> 32 > 0, 'UTF8 cache code must be decoded semantically')
    else:
        data = byte_value(value['data'], nullable=False, limit=32)
        require(data and (len(data) == 1 if kind == 'literal' else True), 'Invalid key byte payload')
        if kind == 'unicode':
            require(not value['flags'] & (1 << 48), 'Unicode key cannot be marked literal')
            integer(value['width'], 0, 2)
        else:
            require(value['flags'] & (1 << 48), 'Literal key lacks the literal flag')
    return value


def validate(state):
    require(isinstance(state, dict) and state.get('schema') == SCHEMA and state.get('schema_version') == 1
            and state.get('adapter') == 'tmux-3.8', 'Unsupported tmux semantic schema/adapter')
    allowed = {'schema', 'schema_version', 'adapter', 'objects', 'sessions', 'windows', 'panes', 'screens',
               'global_options', 'global_environment', 'key_tables', 'paste_buffers', 'messages', 'prompt_history',
               'configuration_files', 'start_time', 'counters', 'grids', 'grid_payload', 'coverage'}
    require(set(state) <= allowed and allowed - {'grid_payload'} <= set(state), 'Missing/unknown tmux root fields')
    require(state['coverage'] == {'source_calls_executed': False, 'source_addresses_exported': False,
                                  'native_callbacks_recreated': True, 'all_allocated_cells': True},
            'Unknown or incomplete tmux coverage contract')
    objects = state['objects']
    require(isinstance(objects, dict) and 0 < len(objects) <= 100000, 'Tmux object count bound')
    for ref, value in objects.items():
        require(isinstance(ref, str) and ID.fullmatch(ref) and isinstance(value, dict), 'Invalid object ID/value')
        require(value.get('kind') == ref.split(':', 1)[0] and value['kind'] in
                {'session', 'window', 'pane', 'screen', 'options', 'environment', 'layout'}, 'Invalid object kind')

    def reference(ref, kind, nullable=False):
        require(nullable and ref is None or isinstance(ref, str) and ref in objects and objects[ref]['kind'] == kind,
                'Dangling or wrongly typed ' + kind + ' reference')

    for plural, kind in [('sessions', 'session'), ('windows', 'window'), ('panes', 'pane'), ('screens', 'screen')]:
        refs = state[plural]
        require(isinstance(refs, list) and 0 < len(refs) <= 8192 and len(set(refs)) == len(refs), 'Topology count/duplicate bound')
        for ref in refs:
            reference(ref, kind)
        require(set(refs) == {ref for ref, value in objects.items() if value['kind'] == kind}, 'Topology does not cover all objects')
        if kind in ['session', 'window', 'pane']:
            require(len({objects[ref]['native_id'] for ref in refs}) == len(refs), 'Duplicate native object IDs')
    require(set(state['global_options']) == {'global_options', 'global_s_options', 'global_w_options'}, 'Global option roots differ')
    for ref in state['global_options'].values():
        reference(ref, 'options')
    reference(state['global_environment'], 'environment')
    option_owners = list(state['global_options'].values())
    environment_owners = [state['global_environment']]
    for glob, scope in [('global_options', 1), ('global_s_options', 2), ('global_w_options', 4)]:
        owner = objects[state['global_options'][glob]]
        require(owner['parent'] is None, 'Global option root must not inherit another table')
        present = {byte_value(entry['name'], nullable=False, cstring=True) for entry in owner['entries'] if not entry['user_defined']}
        expected = {name.encode('ascii') for name, definition in _PROFILE['option_definitions'].items() if definition['scope'] & scope}
        require(present == expected, 'Global builtin option coverage differs from the registered version')

    grids = {row['id']: row for row in state['grids']}
    require(len(grids) == len(state['grids']) and 0 < len(grids) <= 8192, 'Grid count/duplicate bound')
    for ref, row in grids.items():
        require(ID.fullmatch(ref) and ref.startswith('grid:'), 'Invalid grid ID')
        require(set(row) == {'id', 'flags', 'sx', 'sy', 'hscrolled', 'hsize', 'hlimit', 'scroll_added',
                             'scroll_collected', 'scroll_generation'}, 'Invalid grid header fields')
        integer(row['sx'], 1, 65535); integer(row['sy'], 1, 65535)
        integer(row['hsize'], 0, 2000000); integer(row['hlimit'], row['hsize'], (1 << 32) - 1)
        require(row['hsize'] + row['sy'] <= 2000000, 'Total grid rows exceed bound')
        for key in ['flags', 'hscrolled', 'scroll_added', 'scroll_collected', 'scroll_generation']:
            integer(row[key], 0, (1 << 32) - 1)
    grid_owners = []
    pane_owners, screen_owners, linked_windows = [], [], []
    for ref, value in objects.items():
        kind = value['kind']
        for field in INTEGER_FIELDS.get(kind, set()):
            require(field in value, 'Required scalar field is missing')
            typed_integer(value[field], 'window_pane' if kind == 'pane' else kind, 'id' if field == 'native_id' else field)
        if kind in ['session', 'window', 'pane']:
            reference(value['options'], 'options')
            option_owners.append(value['options'])
            integer(value['native_id'], 0, (1 << 32) - 1)
        if kind == 'session':
            require(set(value) == {'kind', 'name', 'cwd', 'options', 'environment', 'links', 'current', 'last',
                                  'creation_time', 'last_attached_time', 'activity_time', 'last_activity_time', 'termios'} |
                    INTEGER_FIELDS[kind], 'Unknown session field')
            byte_value(value['name'], nullable=False, cstring=True); byte_value(value['cwd'], nullable=False, cstring=True)
            reference(value['environment'], 'environment')
            environment_owners.append(value['environment'])
            require(value['attached'] == 0, 'Attached sessions cannot be imported')
            require(value['flags'] & ~1 == 0, 'Unknown session flags')
            for field in ['creation_time', 'last_attached_time', 'activity_time', 'last_activity_time']:
                timeval(value[field])
            indices = []
            for link in value['links']:
                require(set(link) == {'index', 'window', 'flags'}, 'Invalid window link')
                integer(link['index'], 0, (1 << 31) - 1); integer(link['flags'], 0, 15)
                reference(link['window'], 'window'); linked_windows.append(link['window']); indices.append(link['index'])
            require(indices and len(set(indices)) == len(indices) and value['current'] in indices and
                    len(set(value['last'])) == len(value['last']) and set(value['last']) <= set(indices), 'Invalid session link ordering')
            if value['termios'] is not None:
                require(set(value['termios']) == {'c_iflag', 'c_oflag', 'c_cflag', 'c_lflag', 'c_line', 'c_ispeed', 'c_ospeed', 'c_cc'},
                        'Unknown termios semantic field')
                require(len(byte_value(value['termios']['c_cc'], nullable=False, limit=32)) == 32, 'Termios character count differs')
                for field in ['c_iflag', 'c_oflag', 'c_cflag', 'c_lflag', 'c_line', 'c_ispeed', 'c_ospeed']:
                    integer(value['termios'][field], 0, 255 if field == 'c_line' else (1 << 32) - 1)
        elif kind == 'window':
            require(set(value) == {'kind', 'name', 'old_layout', 'options', 'active', 'layout', 'panes', 'last_panes', 'z_index',
                                  'name_time', 'activity_time', 'creation_time', 'inside_cell', 'outside_cell'} | INTEGER_FIELDS[kind],
                    'Unknown window field')
            byte_value(value['name'], nullable=False, cstring=True); byte_value(value['old_layout'], cstring=True)
            reference(value['layout'], 'layout'); reference(value['active'], 'pane')
            require(value['panes'] and len(set(value['panes'])) == len(value['panes']), 'Invalid window pane ordering')
            require(value['active'] in value['panes'] and set(value['last_panes']) <= set(value['panes']) and
                    len(value['last_panes']) == len(set(value['last_panes'])), 'Invalid window active/last pane')
            require(set(value['z_index']) == set(value['panes']) and len(value['z_index']) == len(value['panes']), 'Invalid pane z ordering')
            require(value['flags'] & 0x18 == 0, 'Zoomed windows are not supported')
            integer(value['flags'], 0, 0x3f)
            integer(value['sx'], 1, 65535); integer(value['sy'], 1, 65535)
            for field in ['name_time', 'activity_time', 'creation_time']:
                timeval(value[field])
            for pane in value['panes']:
                reference(pane, 'pane'); require(objects[pane]['window'] == ref, 'Pane/window owner mismatch')
            pane_owners.extend(value['panes'])
            cell(value['inside_cell']); cell(value['outside_cell'])
        elif kind == 'pane':
            require(set(value) == {'kind', 'window', 'options', 'base', 'status_screen', 'active_screen', 'process', 'pty',
                                  'argv', 'shell', 'cwd', 'searchstr', 'cached_gc', 'cached_active_gc', 'border_gc',
                                  'active_border_gc', 'offsets', 'palette', 'parser'} | INTEGER_FIELDS[kind], 'Unknown pane field')
            reference(value['window'], 'window')
            for field in ['base', 'status_screen', 'active_screen']:
                reference(value[field], 'screen')
            require(value['base'] != value['status_screen'] and value['active_screen'] == value['base'], 'Unsupported active screen owner')
            screen_owners.extend([value['base'], value['status_screen']])
            require(ID.fullmatch(value['process']) and ID.fullmatch(value['pty']), 'Invalid resource reference')
            integer(value['flags'], 0, 0x7fffff)
            require(value['flags'] & (0x100 | 0x800 | 0x10000 | 0x10) == 0, 'Unsupported pane lifecycle/zoom flags')
            integer(value['sx'], 1, 65535); integer(value['sy'], 1, 65535)
            for field in ['shell', 'cwd', 'searchstr']:
                byte_value(value[field], cstring=True)
            require(len(value['argv']) <= 100000, 'Pane argv bound')
            for argument in value['argv']:
                byte_value(argument, nullable=False, cstring=True)
            for field in ['cached_gc', 'cached_active_gc', 'border_gc', 'active_border_gc']:
                cell(value[field])
            for field in ['palette', 'default_palette']:
                if value['palette'][field] is not None:
                    require(len(value['palette'][field]) == 256, 'Palette length differs')
                    for colour in value['palette'][field]:
                        integer(colour, -(1 << 31), (1 << 31) - 1)
            require(set(value['palette']) == {'fg', 'bg', 'palette', 'default_palette'}, 'Unknown palette field')
            for field in ['fg', 'bg']:
                integer(value['palette'][field], -(1 << 31), (1 << 31) - 1)
            require(set(value['offsets']) == {'offset', 'pipe_offset'}, 'Unknown pane offset field')
            for number in value['offsets'].values():
                integer(number, 0)
            parser = value['parser']
            require(set(parser) == {'old_cx', 'old_cy', 'old_mode', 'input_end', 'utf8started', 'ch', 'flags',
                                   'cell', 'old_cell', 'utf8data', 'last', 'state'}, 'Unknown parser field')
            require(parser['state'] == 'ground', 'Unsupported parser continuation')
            for field in ['old_cx', 'old_cy', 'old_mode', 'input_end', 'utf8started', 'ch', 'flags']:
                typed_integer(parser[field], 'input_ctx', field)
            for field in ['cell', 'old_cell']:
                require(set(parser[field]) == {'set', 'g0set', 'g1set', 'cell'}, 'Unknown parser cell field')
                for setting in ['set', 'g0set', 'g1set']:
                    typed_integer(parser[field][setting], 'input_cell', setting)
                cell(parser[field]['cell'])
            for field in ['utf8data', 'last']:
                require(set(parser[field]) == {'data', 'size', 'have', 'width'}, 'Unknown parser UTF8 field')
                integer(parser[field]['size'], 0, 32); integer(parser[field]['have'], 0, 32); integer(parser[field]['width'], 0, 255)
                require(len(byte_value(parser[field]['data'], nullable=False, limit=32)) == max(parser[field]['size'], parser[field]['have']),
                        'Parser UTF8 active data length differs')
        elif kind == 'screen':
            require(set(value) == {'kind', 'title', 'path', 'grid', 'saved_grid', 'saved_cell', 'progress_bar',
                                  'hyperlinks_next_inner', 'tabs', 'title_stack', 'selection'} | INTEGER_FIELDS[kind], 'Unknown screen field')
            byte_value(value['title'], cstring=True); byte_value(value['path'], cstring=True)
            require(value['grid'] in grids and (value['saved_grid'] is None or value['saved_grid'] in grids), 'Unknown screen grid')
            grid_owners.append(value['grid'])
            if value['saved_grid'] is not None:
                grid_owners.append(value['saved_grid'])
            tabs = byte_value(value['tabs'])
            require(tabs is None or len(tabs) == (grids[value['grid']]['sx'] + 7) // 8, 'Tab stop width mismatch')
            cell(value['saved_cell'])
            require(set(value['progress_bar']) == {'state', 'progress'}, 'Unknown progress bar field')
            integer(value['progress_bar']['state'], 0, 4); integer(value['progress_bar']['progress'], 0, 100)
            if value['hyperlinks_next_inner'] is not None:
                integer(value['hyperlinks_next_inner'], 0, (1 << 32) - 1)
            require(len(value['title_stack']) <= 100000, 'Title stack bound')
            for title in value['title_stack']:
                byte_value(title, nullable=False, cstring=True)
            if value['selection'] is not None:
                require(set(value['selection']) == {'hidden', 'rectangle', 'modekeys', 'sx', 'sy', 'ex', 'ey', 'clipx', 'cell'},
                        'Unknown selection field')
                for field in ['hidden', 'rectangle', 'modekeys', 'sx', 'sy', 'ex', 'ey', 'clipx']:
                    typed_integer(value['selection'][field], 'screen_sel', field)
                cell(value['selection']['cell'])
        elif kind == 'options':
            require(set(value) == {'kind', 'parent', 'entries'}, 'Unknown options field')
            reference(value['parent'], 'options', nullable=True)
            names = []
            for entry in value['entries']:
                require(set(entry) in [set(['name', 'type', 'table_flags', 'user_defined', 'value', 'fire_count', 'fire_time']),
                                       set(['name', 'type', 'table_flags', 'user_defined', 'array', 'fire_count', 'fire_time'])],
                        'Unknown option entry field')
                names.append(byte_value(entry['name'], nullable=False, cstring=True))
                require(type(entry['user_defined']) is bool, 'Option ownership is not a boolean')
                try:
                    definition = _PROFILE['option_definitions'].get(names[-1].decode('ascii'))
                except UnicodeDecodeError:
                    definition = None
                if entry['user_defined']:
                    require(names[-1].startswith(b'@') and definition is None and entry['type'] == 0 and
                            entry['table_flags'] == 0 and 'value' in entry, 'Invalid user option definition')
                else:
                    require(definition is not None and entry['type'] == definition['type'] and
                            entry['table_flags'] == definition['flags'], 'Builtin option type/flags differ')
                integer(entry['type'], 0, 6)
                integer(entry['table_flags'], 0, (1 << 31) - 1)
                integer(entry['fire_count'], 0, (1 << 32) - 1)
                integer(entry['fire_time'], -(1 << 63), (1 << 63) - 1)
                values = [entry['value']] if 'value' in entry else [item['value'] for item in entry['array']]
                for item in entry.get('array', []):
                    byte_value(item['key'], nullable=False, cstring=True)
                for item in values:
                    if entry['type'] == 0:
                        require(set(item) == {'string'}, 'String option differs'); byte_value(item['string'], nullable=False, cstring=True)
                    elif entry['type'] == 6:
                        require(set(item) == {'commands'}, 'Command option differs'); command_text(item['commands'])
                    elif entry['type'] == 2:
                        require(set(item) == {'key'}, 'Key option differs'); validate_key(item['key'])
                    else:
                        require(set(item) in [{'number'}, {'number', 'choice'}], 'Numeric option differs')
                        integer(item['number'], -(1 << 63), (1 << 64) - 1)
                        if entry['type'] == 1:
                            integer(item['number'], definition['minimum'], definition['maximum'])
                        if entry['type'] == 4:
                            integer(item['number'], 0, 1)
                        if entry['type'] == 5:
                            require('choice' in item, 'Choice option lacks its semantic name')
                            integer(item['number'], 0, len(definition['choices']) - 1)
                            require(byte_value(item['choice'], nullable=False, cstring=True) ==
                                    definition['choices'][item['number']].encode('utf-8'), 'Choice name/index mismatch')
                        if 'choice' in item:
                            byte_value(item['choice'], nullable=False, cstring=True)
            require(len(names) == len(set(names)), 'Duplicate option name')
        elif kind == 'environment':
            require(set(value) == {'kind', 'entries'}, 'Unknown environment field')
            names = []
            for entry in value['entries']:
                require(set(entry) == {'name', 'value', 'flags'}, 'Unknown environment entry')
                names.append(byte_value(entry['name'], nullable=False, cstring=True))
                byte_value(entry['value'], cstring=True); integer(entry['flags'], 0, (1 << 31) - 1)
            require(len(names) == len(set(names)), 'Duplicate environment name')
        elif kind == 'layout':
            require(set(value) == {'kind', 'type', 'flags', 'geometry', 'pane', 'children'}, 'Unknown layout field')
            require(value['type'] in [0, 1, 2] and value['flags'] == 0, 'Unsupported layout type/flags')
            require(set(value['geometry']) == {'sx', 'sy', 'xoff', 'yoff'}, 'Invalid layout geometry')
            for key, number in value['geometry'].items():
                integer(number, 1 if key in ['sx', 'sy'] else 0, 65535)
            reference(value['pane'], 'pane', nullable=True)
            for child in value['children']:
                reference(child, 'layout')
            require((value['type'] == 2 and value['pane'] is not None and not value['children']) or
                    (value['type'] != 2 and value['pane'] is None and len(value['children']) >= 2), 'Invalid layout leaf/container')
    require(len(linked_windows) == len(set(linked_windows)) and set(linked_windows) == set(state['windows']),
            'Linked/shared/orphan windows require another adapter capability')
    require(len(pane_owners) == len(set(pane_owners)) and set(pane_owners) == set(state['panes']), 'Pane ownership differs')
    require(len(screen_owners) == len(set(screen_owners)) and set(screen_owners) == set(state['screens']), 'Screen ownership differs')
    require(len(grid_owners) == len(set(grid_owners)) and set(grid_owners) == set(grids), 'Grid ownership differs')
    require(len(option_owners) == len(set(option_owners)) and set(option_owners) ==
            {ref for ref, value in objects.items() if value['kind'] == 'options'}, 'Options ownership/coverage differs')
    require(len(environment_owners) == len(set(environment_owners)) and set(environment_owners) ==
            {ref for ref, value in objects.items() if value['kind'] == 'environment'}, 'Environment ownership/coverage differs')
    for ref, value in objects.items():
        if value['kind'] == 'options':
            seen = set()
            while ref is not None:
                require(ref not in seen and len(seen) < 128, 'Options parent cycle/depth')
                seen.add(ref); ref = objects[ref]['parent']
    used_layouts = set()
    for ref in state['windows']:
        todo, found = [objects[ref]['layout']], []
        while todo:
            node = todo.pop()
            require(node not in used_layouts, 'Layout cycle/shared node')
            used_layouts.add(node)
            value = objects[node]
            if value['pane'] is not None:
                found.append(value['pane'])
            todo.extend(value['children'])
        require(set(found) == set(objects[ref]['panes']) and len(found) == len(objects[ref]['panes']), 'Layout pane coverage differs')
    require(used_layouts == {ref for ref, value in objects.items() if value['kind'] == 'layout'}, 'Unowned layout object')
    table_names = []
    for table in state['key_tables']:
        require(set(table) == {'name', 'key_bindings', 'default_key_bindings'}, 'Unknown key table field')
        table_names.append(byte_value(table['name'], nullable=False, cstring=True))
        for field in ['key_bindings', 'default_key_bindings']:
            keys = []
            for binding in table[field]:
                require(set(binding) == {'key', 'flags', 'note', 'commands'}, 'Unknown key binding field')
                validate_key(binding['key']); keys.append(json.dumps(binding['key'], sort_keys=True))
                require(binding['key']['flags'] == 0, 'Persistent native key bindings cannot contain transient flags')
                integer(binding['flags'], 0, 1); byte_value(binding['note'], cstring=True)
                require(isinstance(binding['commands'], list), 'Key binding must own a concrete command list')
                command_text(binding['commands'])
            require(len(keys) == len(set(keys)), 'Duplicate key binding')
    require(len(table_names) == len(set(table_names)), 'Duplicate key table name')
    paste_names, paste_orders = [], []
    for buffer in state['paste_buffers']:
        require(set(buffer) == {'name', 'data', 'automatic', 'order', 'created'}, 'Unknown paste buffer field')
        name = byte_value(buffer['name'], nullable=False, cstring=True)
        require(name, 'Empty paste buffer name')
        paste_names.append(name); paste_orders.append(buffer['order'])
        require(byte_value(buffer['data'], nullable=False, limit=128 * 1024 * 1024), 'Empty paste buffer unsupported')
        integer(buffer['automatic'], 0, 1); integer(buffer['order'], 0, (1 << 32) - 1)
        integer(buffer['created'], -(1 << 63), (1 << 63) - 1)
    require(len(paste_names) == len(set(paste_names)) and len(paste_orders) == len(set(paste_orders)) and
            paste_orders == sorted(paste_orders), 'Paste names/order must be unique and ordered')
    require(len(state['prompt_history']) == 2, 'Prompt history type count differs')
    for history in state['prompt_history']:
        require(len(history) <= 100000, 'Prompt history count bound')
        for item in history:
            byte_value(item, nullable=False, cstring=True)
    for message in state['messages']:
        require(set(message) == {'data', 'number', 'time'}, 'Unknown message field')
        byte_value(message['data'], nullable=False, cstring=True); integer(message['number'], 0, (1 << 32) - 1)
        timeval(message['time'])
    for item in state['configuration_files']:
        byte_value(item, nullable=False, cstring=True)
    timeval(state['start_time'])
    expected_counters = {'next_session_id', 'next_window_id', 'next_window_pane_id', 'next_active_point',
                         'paste_next_index', 'paste_next_order', 'paste_num_automatic', 'message_next'}
    require(set(state['counters']) == expected_counters, 'Unknown counter fields')
    for value in state['counters'].values():
        integer(value, 0, (1 << 32) - 1)
    for plural, counter in [('sessions', 'next_session_id'), ('windows', 'next_window_id'), ('panes', 'next_window_pane_id')]:
        require(state['counters'][counter] > max(objects[ref]['native_id'] for ref in state[plural]), 'Native ID counter would collide')
    require(state['counters']['paste_num_automatic'] == sum(buffer['automatic'] for buffer in state['paste_buffers']),
            'Automatic paste count differs')
    return {'status': 'TMUX_SEMANTIC_GRAPH_VALID', 'objects': len(objects),
            'panes': len(state['panes']), 'grids': len(grids)}


_validate_graph = validate


def validate(state):
    try:
        return _validate_graph(state)
    except TmuxStateError:
        raise
    except (KeyError, TypeError, AttributeError, IndexError, OverflowError) as error:
        raise TmuxStateError('Malformed tmux semantic graph') from error


def validate_rows(state, rows):
    """Yield validated records while bounding and counting every serialized row."""
    headers = {row['id']: row for row in state['grids']}
    seen = set()
    current = None
    expected_row = 0
    for row in rows:
        require(isinstance(row, dict), 'Grid record is not an object')
        kind = row.get('record')
        if kind == 'grid':
            require(current is None and row.get('id') in headers and row['id'] not in seen, 'Duplicate/interleaved grid record')
            require({key: value for key, value in row.items() if key != 'record'} == headers[row['id']], 'Grid header mismatch')
            current = row['id']; seen.add(current); expected_row = 0
        elif kind == 'row':
            require(set(row) == {'record', 'grid', 'index', 'cellused', 'cellsize', 'flags', 'time', 'osc133', 'cells'},
                    'Unknown grid row field')
            require(current is not None and row['grid'] == current and row['index'] == expected_row,
                    'Grid row order mismatch')
            require(expected_row < headers[current]['hsize'] + headers[current]['sy'], 'Too many grid rows')
            integer(row['cellsize'], 0, 65535); integer(row['cellused'], 0, row['cellsize'])
            integer(row['flags'], 0, 65535); integer(row['time'], 0, (1 << 32) - 1)
            require(set(row['osc133']) == {'prompt_col', 'cmd_col', 'out_start_col', 'out_end_col', 'exit_status'}, 'OSC133 fields differ')
            for key, value in row['osc133'].items():
                integer(value, 0, 255 if key == 'exit_status' else 65535)
            cells = byte_value(row['cells'], nullable=False, limit=65535 * 53)
            for _ in decode_cells(cells, row['cellsize']):
                pass
            expected_row += 1
        elif kind == 'grid_end':
            require(set(row) == {'record', 'grid', 'rows'} and current is not None and row['grid'] == current and
                    row['rows'] == expected_row == headers[current]['hsize'] + headers[current]['sy'], 'Grid end count mismatch')
            current = None
        else:
            raise TmuxStateError('Unknown grid record type')
        yield row
    require(current is None and seen == set(headers), 'Missing/incomplete grids')
