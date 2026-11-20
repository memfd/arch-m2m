# SPDX-License-Identifier: MIT AND ISC
"""Typed tmux3.8 export from frozen memory, without executing source code.

The grid decoding follows the ISC-licensed tmux grid/utf8 representation.
Copyright (c) 2007, 2008 Nicholas Marriott <nicholas.marriott@gmail.com>.
Permission to use, copy, modify, and distribute this software for any purpose
with or without fee is hereby granted, provided that the above copyright notice
and this permission notice appear in all copies. THE SOFTWARE IS PROVIDED
"AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE
INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT
SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF MIND, USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
"""
import struct
from .memory import ProcessMemory, TypedReader, TmuxStateError, require
from .state import SCHEMA, blob, encode_cell

SESSION_SCALARS = ['flags', 'attached', 'statusat', 'statuslines']
WINDOW_SCALARS = ['sx', 'sy', 'manual_sx', 'manual_sy', 'xpixel', 'ypixel', 'new_sx', 'new_sy',
                  'new_xpixel', 'new_ypixel', 'lastlayout', 'flags', 'sb', 'sb_pos',
                  'last_new_pane_x', 'last_new_pane_y']
PANE_SCALARS = ['active_point', 'sx', 'sy', 'xoff', 'yoff', 'flags', 'status', 'base_offset',
                'searchregex', 'border_gc_set', 'active_border_gc_set', 'cached_dim', 'cached_active_dim',
                'last_theme', 'control_bg', 'control_fg', 'prompt_cx', 'output_generation',
                'last_output_time', 'last_prompt_time', 'cmd_start_time', 'cmd_end_time', 'cmd_status',
                'sb_slider_y', 'sb_slider_h', 'sb_auto_visible', 'sb_auto_hover']
SCREEN_SCALARS = ['cx', 'cy', 'cstyle', 'default_cstyle', 'ccolour', 'default_ccolour',
                  'rupper', 'rlower', 'mode', 'default_mode', 'saved_cx', 'saved_cy', 'saved_flags']


class Exporter:
    def __init__(self, reader, process_ref=None, pty_ref=None):
        self.r = reader
        self.identities = {}
        self.objects = {}
        self.grids = []
        self.process_ref = process_ref or (lambda pid: 'process:' + str(pid))
        self.pty_ref = pty_ref or (lambda path: 'pty:' + path.rsplit(b'/', 1)[-1].decode('ascii'))
        self.utf8 = None
        self.command_nodes = 0

    def key(self, code):
        require(0 <= code < (1 << 56), 'Unknown key-code high bits')
        modifiers, flags = code & (0xff << 40), code & (0xff << 48)
        require(modifiers & ~(0x70 << 40) == 0 and flags & ~(0x7f << 48) == 0,
                'Unknown key modifiers/flags')
        base = code & ((1 << 40) - 1)
        common = {'modifiers': modifiers, 'flags': flags}
        if flags & (1 << 48):
            require(base <= 255, 'Literal key has non-byte payload')
            return {'kind': 'literal', 'data': blob(bytes([base])), **common}
        if base >> 32 == 0 and base > 127:
            data, width = self.utf8_value(base, 0)
            require(data, 'Invalid Unicode key encoding')
            if len(data) <= 3:
                canonical = (len(data) << 24) | ((width + 1) << 29) | int.from_bytes(data.ljust(3, b'\0'), 'little')
                require(canonical == base, 'Noncanonical inline Unicode key has significant unused bits')
            return {'kind': 'unicode', 'data': blob(data), 'width': width, **common}
        return {'kind': 'code', 'code': base, **common}

    def identify(self, kind, address, native_id=None):
        if not address:
            return None
        key = kind, address
        if key not in self.identities:
            number = native_id if native_id is not None else sum(k[0] == kind for k in self.identities)
            ref = kind + ':' + str(number)
            require(ref not in self.identities.values(), 'Object identity collision')
            self.identities[key] = ref
        return self.identities[key]

    def store(self, kind, address, callback):
        if not address:
            return None
        ref = self.identify(kind, address)
        if ref not in self.objects:
            require(len(self.objects) < 100000, 'Tmux object bound')
            self.objects[ref] = {'kind': kind, 'incomplete': True}
            self.objects[ref] = {'kind': kind, **callback(address)}
        return ref

    def strings(self, pointer, count):
        require(0 <= count <= 100000, 'String vector count bound')
        return [blob(self.r.mem.cstring(self.r.ptr(pointer + i * 8))) for i in range(count)]

    def string(self, address, typ, field):
        return blob(self.r.string(address, typ, field))

    def timeval(self, address, typ, field):
        return {name: self.r.value(address, typ, field + '.' + name) for name in ['tv_sec', 'tv_usec']}

    def cell(self, address):
        r = self.r
        size = r.value(address, 'grid_cell', 'data.size')
        have = r.value(address, 'grid_cell', 'data.have')
        require(0 <= size <= 32 and 0 <= have <= 32, 'Inline cell byte bound')
        require(r.value(address, 'grid_cell', 'link') == 0, 'Hyperlink cells are unsupported in tmux adapter schema1')
        result = r.scalars(address, 'grid_cell', ['attr', 'flags', 'fg', 'bg', 'us'])
        result.update(data=blob(r.raw(address, 'grid_cell', 'data.data')[:size]), have=have,
                      width=r.value(address, 'grid_cell', 'data.width'), link=0)
        return result

    def inactive_event(self, address, role):
        # EVLIST_TIMEOUT|ACTIVE|ACTIVE_LATER: no timer continuation is discarded.
        flags = self.r.value(address, 'event', 'ev_evcallback.evcb_flags')
        require(flags & 0x29 == 0, 'Active timer/event is unsupported: ' + role)

    def empty_buffer(self, address):
        require(address and self.r.value(address, 'evbuffer', 'total_len') == 0,
                'Pending tmux terminal I/O must settle before export')

    def environment(self, address):
        def decode(pointer):
            r = self.r
            entries = []
            for entry in r.tree(r.ptr(pointer), 'environ_entry', 'entry'):
                entries.append({'name': self.string(entry, 'environ_entry', 'name'),
                                'value': self.string(entry, 'environ_entry', 'value'),
                                'flags': r.value(entry, 'environ_entry', 'flags')})
            entries.sort(key=lambda row: row['name']['base64'])
            return {'entries': entries}
        return self.store('environment', address, decode)

    def commands(self, address, depth=0):
        if not address:
            return None
        require(depth <= 32, 'Nested command depth bound')
        r = self.r

        def arg(pointer):
            tag = r.value(pointer, 'args_value', 'type')
            if tag == 1:
                return {'string': self.string(pointer, 'args_value', 'string')}
            if tag == 2:
                nested = r.value(pointer, 'args_value', 'cmdlist')
                require(nested, 'Null nested command argument is unsupported')
                return {'commands': self.commands(nested, depth + 1)}
            raise TmuxStateError('Unsupported command argument tag')

        head = r.value(address, 'cmd_list', 'list')
        rows = []
        for command in r.queue(r.ptr(head) if head else 0, 'cmd', 'qentry'):
            self.command_nodes += 1
            require(self.command_nodes <= 100000, 'Total command graph bound')
            entry = r.value(command, 'cmd', 'entry')
            # cmd_entry.name is the first field; registered source contains its immutable string.
            name = blob(r.mem.cstring(r.ptr(entry)))
            args = r.value(command, 'cmd', 'args')
            flags = []
            for flag in r.tree(r.value(args, 'args', 'tree.rbh_root'), 'args_entry', 'entry'):
                values = [arg(value) for value in r.queue(r.value(flag, 'args_entry', 'values.tqh_first'),
                                                          'args_value', 'entry')]
                flags.append({'flag': r.value(flag, 'args_entry', 'flag'),
                              'count': r.value(flag, 'args_entry', 'count'),
                              'flags': r.value(flag, 'args_entry', 'flags'), 'values': values})
            count = r.value(args, 'args', 'count')
            require(0 <= count <= 100000, 'Command argument count bound')
            values = r.value(args, 'args', 'values')
            rows.append({'name': name, 'flags': sorted(flags, key=lambda row: row['flag']),
                         'arguments': [arg(values + i * r.profile['types']['args_value']['size']) for i in range(count)],
                         'list_group': r.value(address, 'cmd_list', 'group'),
                         'group': r.value(command, 'cmd', 'group'), 'parse_flags': r.value(command, 'cmd', 'parse_flags'),
                         'file': self.string(command, 'cmd', 'file'), 'line': r.value(command, 'cmd', 'line')})
        return rows

    def options(self, address):
        def decode(pointer):
            r = self.r
            entries = []
            for entry in r.tree(r.value(pointer, 'options', 'tree.rbh_root'), 'options_entry', 'entry'):
                table = r.value(entry, 'options_entry', 'tableentry')
                require(not r.value(entry, 'options_entry', 'monitor_data'),
                        'Monitored hook continuations require another adapter capability')
                typ = r.value(table, 'options_table_entry', 'type') if table else 0
                flags = r.value(table, 'options_table_entry', 'flags') if table else 0
                require(0 <= typ <= 6, 'Unknown option value type')

                def value(where):
                    if typ == 0:
                        return {'string': blob(r.mem.cstring(r.ptr(where)))}
                    if typ == 6:
                        return {'commands': self.commands(r.ptr(where))}
                    number = int.from_bytes(r.mem.read(where, 8), 'little', signed=typ != 2)
                    if typ == 2:
                        return {'key': self.key(number)}
                    result = {'number': number}
                    if typ == 5:
                        choices = r.value(table, 'options_table_entry', 'choices')
                        require(0 <= number <= 1024, 'Option choice bound')
                        result['choice'] = blob(r.mem.cstring(r.ptr(choices + number * 8)))
                    return result

                row = {'name': self.string(entry, 'options_entry', 'name'), 'type': typ,
                       'table_flags': flags, 'user_defined': not bool(table)}
                if flags & 1:
                    row['array'] = [{'key': self.string(item, 'options_array_item', 'key'),
                                     'value': value(r.address(item, 'options_array_item', 'value'))}
                                    for item in r.tree(r.value(entry, 'options_entry', 'value.array.rbh_root'),
                                                       'options_array_item', 'entry')]
                    row['array'].sort(key=lambda item: item['key']['base64'])
                else:
                    row['value'] = value(r.address(entry, 'options_entry', 'value'))
                # These counters are logical event history, not the callback allocation.
                row.update(r.scalars(entry, 'options_entry', ['fire_count', 'fire_time']))
                entries.append(row)
            entries.sort(key=lambda row: row['name']['base64'])
            return {'parent': self.options(r.value(pointer, 'options', 'parent')), 'entries': entries}
        return self.store('options', address, decode)

    def layout(self, address):
        def decode(pointer):
            r = self.r
            flags = r.value(pointer, 'layout_cell', 'flags')
            require(flags == 0, 'Floating/hidden layout cells need another adapter capability')
            return {'type': r.value(pointer, 'layout_cell', 'type'), 'flags': flags,
                    'geometry': {name: r.value(pointer, 'layout_cell', 'g.' + name) for name in ['sx', 'sy', 'xoff', 'yoff']},
                    'pane': self.identify('pane', r.value(pointer, 'layout_cell', 'wp')),
                    'children': [self.layout(child) for child in r.queue(r.value(pointer, 'layout_cell', 'cells.tqh_first'),
                                                                        'layout_cell', 'entry')]}
        return self.store('layout', address, decode)

    def grid(self, address):
        ref = self.identify('grid', address)
        if address and not any(pointer == address for _, pointer in self.grids):
            self.grids.append((ref, address))
        return ref

    def screen(self, address):
        def decode(pointer):
            r = self.r
            result = r.scalars(pointer, 'screen', SCREEN_SCALARS)
            result.update(title=self.string(pointer, 'screen', 'title'), path=self.string(pointer, 'screen', 'path'),
                          grid=self.grid(r.value(pointer, 'screen', 'grid')),
                          saved_grid=self.grid(r.value(pointer, 'screen', 'saved_grid')),
                          saved_cell=self.cell(r.address(pointer, 'screen', 'saved_cell')),
                          progress_bar={name: r.value(pointer, 'screen', 'progress_bar.' + name) for name in ['state', 'progress']})
            require(not r.value(pointer, 'screen', 'images.tqh_first') and
                    not r.value(pointer, 'screen', 'saved_images.tqh_first'), 'Sixel/image objects require another adapter')
            hyperlinks = r.value(pointer, 'screen', 'hyperlinks')
            if hyperlinks:
                require(not r.value(hyperlinks, 'hyperlinks', 'by_inner.rbh_root') and
                        not r.value(hyperlinks, 'hyperlinks', 'by_uri.rbh_root'), 'Hyperlink table is not empty')
            result['hyperlinks_next_inner'] = r.value(hyperlinks, 'hyperlinks', 'next_inner') if hyperlinks else None
            grid = r.value(pointer, 'screen', 'grid')
            width = r.value(grid, 'grid', 'sx')
            tabs = r.value(pointer, 'screen', 'tabs')
            result['tabs'] = blob(r.mem.read(tabs, (width + 7) // 8)) if tabs else None
            titles = r.value(pointer, 'screen', 'titles')
            result['title_stack'] = [self.string(item, 'screen_title_entry', 'text')
                                     for item in r.queue(r.ptr(titles) if titles else 0, 'screen_title_entry', 'entry')]
            require(len(result['title_stack']) == r.value(pointer, 'screen', 'ntitles'), 'Title stack count differs')
            selection = r.value(pointer, 'screen', 'sel')
            result['selection'] = None if not selection else {
                **r.scalars(selection, 'screen_sel', ['hidden', 'rectangle', 'modekeys', 'sx', 'sy', 'ex', 'ey', 'clipx']),
                'cell': self.cell(r.address(selection, 'screen_sel', 'cell'))}
            write = r.value(pointer, 'screen', 'write_list')
            if write:
                height = r.value(grid, 'grid', 'sy')
                for index in range(height):
                    row = write + index * r.profile['types']['screen_write_cline']['size']
                    require(not r.value(row, 'screen_write_cline', 'items.tqh_first'), 'Pending screen write list is unsupported')
            return result
        return self.store('screen', address, decode)

    def parser(self, address):
        r = self.r
        require(r.value(address, 'input_ctx', 'state') == r.global_address('input_state_ground'),
                'Only the ground terminal parser is supported')
        require(r.value(address, 'input_ctx', 'request_count') == 0 and
                not r.value(address, 'input_ctx', 'requests.tqh_first'), 'Pending terminal requests are unsupported')
        self.inactive_event(r.address(address, 'input_ctx', 'ground_timer'), 'parser.ground_timer')
        self.inactive_event(r.address(address, 'input_ctx', 'request_timer'), 'parser.request_timer')
        self.empty_buffer(r.value(address, 'input_ctx', 'since_ground'))
        result = r.scalars(address, 'input_ctx', ['old_cx', 'old_cy', 'old_mode', 'input_end', 'utf8started', 'ch', 'flags'])
        for name in ['cell', 'old_cell']:
            cell = r.address(address, 'input_ctx', name)
            result[name] = {**r.scalars(cell, 'input_cell', ['set', 'g0set', 'g1set']),
                            'cell': self.cell(r.address(cell, 'input_cell', 'cell'))}
        for name in ['utf8data', 'last']:
            data = r.address(address, 'input_ctx', name)
            size, have = r.value(data, 'utf8_data', 'size'), r.value(data, 'utf8_data', 'have')
            require(0 <= size <= 32 and 0 <= have <= 32, 'Parser UTF8 bound')
            result[name] = {'data': blob(r.raw(data, 'utf8_data', 'data')[:max(size, have)]),
                            'size': size, 'have': have, 'width': r.value(data, 'utf8_data', 'width')}
        # Ground-state parser scratch allocations and freelist item are rebuilt.
        require(r.value(address, 'input_ctx', 'input_len') == 0, 'Parser has pending input bytes')
        result['state'] = 'ground'
        return result

    def pane(self, pointer):
        r = self.r
        require(not r.value(pointer, 'window_pane', 'modes.tqh_first'), 'Active pane mode is unsupported')
        for field in ['prompt', 'prompt_data', 'wait_item', 'editor', 'pipe_event', 'saved_layout_cell']:
            require(not r.value(pointer, 'window_pane', field), 'Unsupported pane continuation: ' + field)
        require(r.value(pointer, 'window_pane', 'pipe_fd') == -1, 'Pane pipe is unsupported')
        require(not r.value(pointer, 'window_pane', 'resize_queue.tqh_first'), 'Pending pane resize is unsupported')
        for event in ['resize_timer', 'sync_timer', 'sb_auto_timer']:
            self.inactive_event(r.address(pointer, 'window_pane', event), 'pane.' + event)
        bev = r.value(pointer, 'window_pane', 'event')
        self.empty_buffer(r.value(bev, 'bufferevent', 'input'))
        self.empty_buffer(r.value(bev, 'bufferevent', 'output'))
        result = r.scalars(pointer, 'window_pane', PANE_SCALARS)
        require(result['flags'] & (0x100 | 0x800 | 0x10000) == 0, 'Dead/empty/destroyed pane is unsupported')
        result.update(native_id=r.value(pointer, 'window_pane', 'id'),
                      window=self.identify('window', r.value(pointer, 'window_pane', 'window')),
                      options=self.options(r.value(pointer, 'window_pane', 'options')),
                      base=self.screen(r.address(pointer, 'window_pane', 'base')),
                      status_screen=self.screen(r.address(pointer, 'window_pane', 'status_screen')),
                      active_screen=self.screen(r.value(pointer, 'window_pane', 'screen')),
                      process=self.process_ref(r.value(pointer, 'window_pane', 'pid')))
        tty = r.raw(pointer, 'window_pane', 'tty').split(b'\0', 1)[0]
        require(tty.startswith(b'/dev/pts/') and tty[9:].isdigit(), 'Pane has no internal PTY slave')
        result['pty'] = self.pty_ref(tty)
        result['argv'] = self.strings(r.value(pointer, 'window_pane', 'argv'), r.value(pointer, 'window_pane', 'argc'))
        for field in ['shell', 'cwd', 'searchstr']:
            result[field] = self.string(pointer, 'window_pane', field)
        for field in ['cached_gc', 'cached_active_gc', 'border_gc', 'active_border_gc']:
            result[field] = self.cell(r.address(pointer, 'window_pane', field))
        result['offsets'] = {field: r.value(pointer, 'window_pane', field + '.used') for field in ['offset', 'pipe_offset']}
        palette = r.address(pointer, 'window_pane', 'palette')
        result['palette'] = r.scalars(palette, 'colour_palette', ['fg', 'bg'])
        for field in ['palette', 'default_palette']:
            data = r.value(palette, 'colour_palette', field)
            result['palette'][field] = list(struct.unpack('<256i', r.mem.read(data, 1024))) if data else None
        result['parser'] = self.parser(r.value(pointer, 'window_pane', 'ictx'))
        return result

    def window(self, pointer):
        r = self.r
        for name in ['saved_layout_root', 'modal', 'modal_last', 'was_zoomed', 'menu']:
            require(not r.value(pointer, 'window', name), 'Unsupported zoom/modal window state: ' + name)
        require(not r.value(pointer, 'window', 'alerts_queued'), 'Pending window alert is unsupported')
        for event in ['name_event', 'alerts_timer', 'offset_timer']:
            self.inactive_event(r.address(pointer, 'window', event), 'window.' + event)
        result = r.scalars(pointer, 'window', WINDOW_SCALARS)
        require(result['flags'] & 0x18 == 0, 'Zoomed window requires another adapter capability')
        result.update(native_id=r.value(pointer, 'window', 'id'), name=self.string(pointer, 'window', 'name'),
                      old_layout=self.string(pointer, 'window', 'old_layout'),
                      options=self.options(r.value(pointer, 'window', 'options')),
                      active=self.identify('pane', r.value(pointer, 'window', 'active')),
                      layout=self.layout(r.value(pointer, 'window', 'layout_root')))
        for field, entry in [('panes', 'entry'), ('last_panes', 'sentry'), ('z_index', 'zentry')]:
            result[field] = [self.identify('pane', pane) for pane in r.queue(r.value(pointer, 'window', field + '.tqh_first'),
                                                                           'window_pane', entry)]
        for field in ['name_time', 'activity_time', 'creation_time']:
            result[field] = self.timeval(pointer, 'window', field)
        for field in ['inside_cell', 'outside_cell']:
            result[field] = self.cell(r.address(pointer, 'window', field))
        return result

    def session(self, pointer):
        r = self.r
        self.inactive_event(r.address(pointer, 'session', 'lock_timer'), 'session.lock_timer')
        result = r.scalars(pointer, 'session', SESSION_SCALARS)
        require(result['attached'] == 0, 'Attached session is unsupported')
        result.update(native_id=r.value(pointer, 'session', 'id'), name=self.string(pointer, 'session', 'name'),
                      cwd=self.string(pointer, 'session', 'cwd'), options=self.options(r.value(pointer, 'session', 'options')),
                      environment=self.environment(r.value(pointer, 'session', 'environ')))
        links = r.tree(r.value(pointer, 'session', 'windows.rbh_root'), 'winlink', 'entry')
        indices = {link: r.value(link, 'winlink', 'idx') for link in links}
        result['links'] = [{'index': indices[link], 'window': self.identify('window', r.value(link, 'winlink', 'window')),
                            'flags': r.value(link, 'winlink', 'flags')} for link in links]
        result['links'].sort(key=lambda row: row['index'])
        result['current'] = indices[r.value(pointer, 'session', 'curw')]
        result['last'] = [indices[link] for link in r.queue(r.value(pointer, 'session', 'lastw.tqh_first'), 'winlink', 'sentry')]
        for field in ['creation_time', 'last_attached_time', 'activity_time', 'last_activity_time']:
            result[field] = self.timeval(pointer, 'session', field)
        termios = r.value(pointer, 'session', 'tio')
        result['termios'] = None if not termios else {
            **r.scalars(termios, 'termios', ['c_iflag', 'c_oflag', 'c_cflag', 'c_lflag', 'c_line', 'c_ispeed', 'c_ospeed']),
            'c_cc': blob(r.raw(termios, 'termios', 'c_cc'))}
        return result

    def export(self):
        r = self.r
        require(not r.global_pointer('clients'), 'Attached clients are unsupported')
        require(not r.global_pointer('all_jobs'), 'External tmux jobs are unsupported')
        require(not r.global_pointer('format_jobs'), 'Format jobs/caches require another adapter capability')
        require(not r.global_pointer('wait_channels'), 'Wait channels require another adapter capability')
        require(not r.global_pointer('session_groups'), 'Grouped sessions require another adapter capability')
        marked = r.global_address('marked_pane')
        require(not any(r.value(marked, 'cmd_find_state', field) for field in ['current', 's', 'wl', 'w', 'wp']),
                'Marked pane references require another adapter capability')
        require(r.global_integer('cfg_finished') != 0 and r.global_integer('cfg_ncauses') == 0,
                'Configuration execution/errors are not quiescent')
        order = {}
        for kind, typ, glob, entry in [('session', 'session', 'sessions', 'entry'),
                                      ('window', 'window', 'windows', 'entry'),
                                      ('pane', 'window_pane', 'all_window_panes', 'tree_entry')]:
            pointers = r.tree(r.global_pointer(glob), typ, entry)
            require(0 < len(pointers) <= 4096, 'Empty or oversized tmux topology')
            pointers.sort(key=lambda pointer: r.value(pointer, typ, 'id'))
            order[kind + 's'] = pointers
            for pointer in pointers:
                self.identify(kind, pointer, r.value(pointer, typ, 'id'))
        result = {'schema': SCHEMA, 'adapter': 'tmux-3.8', 'schema_version': 1,
                  'objects': self.objects, 'global_options': {}, 'screens': [],
                  'coverage': {'source_calls_executed': False, 'source_addresses_exported': False,
                               'native_callbacks_recreated': True, 'all_allocated_cells': True}}
        for glob in ['global_options', 'global_s_options', 'global_w_options']:
            result['global_options'][glob] = self.options(r.global_pointer(glob))
        result['global_environment'] = self.environment(r.global_pointer('global_environ'))
        for kind, callback in [('session', self.session), ('window', self.window), ('pane', self.pane)]:
            result[kind + 's'] = [self.store(kind, pointer, callback) for pointer in order[kind + 's']]
        result['screens'] = sorted(ref for ref, obj in self.objects.items() if obj['kind'] == 'screen')
        result['key_tables'] = []
        for table in r.tree(r.global_pointer('key_tables'), 'key_table', 'entry'):
            row = {'name': self.string(table, 'key_table', 'name')}
            for field in ['key_bindings', 'default_key_bindings']:
                row[field] = [{'key': self.key(r.value(binding, 'key_binding', 'key')),
                               'flags': r.value(binding, 'key_binding', 'flags'),
                               'note': self.string(binding, 'key_binding', 'note'),
                               'commands': self.commands(r.value(binding, 'key_binding', 'cmdlist'))}
                              for binding in r.tree(r.value(table, 'key_table', field + '.rbh_root'), 'key_binding', 'entry')]
                import json
                row[field].sort(key=lambda binding: json.dumps(binding['key'], sort_keys=True))
            result['key_tables'].append(row)
        result['key_tables'].sort(key=lambda row: row['name']['base64'])
        result['paste_buffers'] = []
        for buffer in r.tree(r.global_pointer('paste_by_name'), 'paste_buffer', 'name_entry'):
            size = r.value(buffer, 'paste_buffer', 'size')
            require(0 < size <= 128 * 1024 * 1024, 'Paste buffer size bound')
            result['paste_buffers'].append({'name': self.string(buffer, 'paste_buffer', 'name'),
                                           'data': blob(r.mem.read(r.value(buffer, 'paste_buffer', 'data'), size)),
                                           **r.scalars(buffer, 'paste_buffer', ['automatic', 'order', 'created'])})
        result['paste_buffers'].sort(key=lambda row: row['order'])
        result['messages'] = [{'data': self.string(message, 'message_entry', 'msg'),
                               'number': r.value(message, 'message_entry', 'msg_num'),
                               'time': self.timeval(message, 'message_entry', 'msg_time')}
                              for message in r.queue(r.global_pointer('message_log'), 'message_entry', 'entry')]
        result['prompt_history'] = []
        history_count = r.profile['globals']['prompt_hsize']['size'] // 4
        require(history_count == r.profile['globals']['prompt_hlist']['size'] // 8, 'Prompt history ABI differs')
        for index in range(history_count):
            count = int.from_bytes(r.mem.read(r.global_address('prompt_hsize') + 4 * index, 4), 'little')
            result['prompt_history'].append(self.strings(r.ptr(r.global_address('prompt_hlist') + 8 * index), count))
        result['configuration_files'] = self.strings(r.global_pointer('cfg_files'), r.global_integer('cfg_nfiles'))
        result['start_time'] = dict(zip(['tv_sec', 'tv_usec'], struct.unpack('<qq', r.mem.read(r.global_address('start_time'), 16))))
        result['counters'] = {name: r.global_integer(name) for name in ['next_session_id', 'next_window_id',
            'next_window_pane_id', 'next_active_point', 'paste_next_index', 'paste_next_order', 'paste_num_automatic', 'message_next']}
        result['grids'] = [self.grid_header(ref, pointer) for ref, pointer in self.grids]
        return result

    def grid_header(self, ref, pointer):
        header = self.r.scalars(pointer, 'grid', ['flags', 'sx', 'sy', 'hscrolled', 'hsize', 'hlimit',
                                                   'scroll_added', 'scroll_collected', 'scroll_generation'])
        require(0 < header['sx'] <= 65535 and 0 < header['sy'] <= 65535 and
                0 <= header['hsize'] <= header['hlimit'] and header['hsize'] + header['sy'] <= 2000000,
                'Grid dimension/history bound')
        return {'id': ref, **header}

    def utf8_table(self):
        if self.utf8 is None:
            self.utf8 = {}
            r = self.r
            for item in r.tree(r.global_pointer('utf8_index_tree'), 'utf8_item', 'index_entry', 1000000):
                index, size = r.value(item, 'utf8_item', 'index'), r.value(item, 'utf8_item', 'size')
                require(0 <= index < 1 << 24 and 0 <= size <= 32 and index not in self.utf8, 'UTF8 cache index/size bound')
                self.utf8[index] = r.raw(item, 'utf8_item', 'data')[:size]
        return self.utf8

    def utf8_value(self, code, flags):
        if flags & 0x80:  # GRID_FLAG_TAB: encoded value is a display width.
            require(0 <= code <= 32, 'Tab cell width exceeds the native UTF8 buffer')
            return b' ' * code, code
        size, width = (code >> 24) & 31, ((code >> 29) - 1) & 255
        if size <= 3:
            return (code & 0xffffff).to_bytes(3, 'little')[:size], width
        data = self.utf8_table().get(code & 0xffffff)
        require(data is not None and len(data) >= size, 'Missing UTF8 indirect cache entry')
        return data[:size], width

    def rows(self):
        r = self.r
        for ref, pointer in self.grids:
            header = self.grid_header(ref, pointer)
            yield {'record': 'grid', **header}
            lines = r.value(pointer, 'grid', 'linedata')
            for index in range(header['hsize'] + header['sy']):
                line = lines + index * r.profile['types']['grid_line']['size']
                used, size = r.value(line, 'grid_line', 'cellused'), r.value(line, 'grid_line', 'cellsize')
                require(0 <= used <= size <= 65535, 'Grid row cell bound')
                cells = r.value(line, 'grid_line', 'celldata')
                extended = r.value(line, 'grid_line', 'extddata')
                extended_count = r.value(line, 'grid_line', 'extdsize')
                require(0 <= extended_count <= 1000000, 'Extended cell bound')
                compact = r.mem.read(cells, size * 5)
                ext = r.mem.read(extended, extended_count * 23)
                output = bytearray()
                for x in range(size):
                    item = compact[x * 5:x * 5 + 5]
                    flags = item[4]
                    if flags & 8:
                        slot = int.from_bytes(item[:4], 'little')
                        require(slot < extended_count, 'Invalid extended cell index')
                        code, attr, flags, fg, bg, us, link = struct.unpack_from('<IHBiiiI', ext, slot * 23)
                        data, width = self.utf8_value(code, flags)
                        if flags & 0x80:
                            flags &= ~4  # grid_set_tab clears GRID_FLAG_PADDING.
                    else:
                        attr, fg, bg, char = item[:4]
                        fg |= 0x1000000 if flags & 1 else 0
                        bg |= 0x1000000 if flags & 2 else 0
                        flags &= ~3
                        us, link, data, width = 8, 0, bytes([char]), 1
                    output.extend(encode_cell({'attr': attr, 'flags': flags, 'fg': fg, 'bg': bg,
                                               'us': us, 'link': link, 'width': width, 'data': data}))
                yield {'record': 'row', 'grid': ref, 'index': index, 'cellused': used, 'cellsize': size,
                       'flags': r.value(line, 'grid_line', 'flags') & ~2,
                       'time': r.value(line, 'grid_line', 'time'),
                       'osc133': {name: r.value(line, 'grid_line', 'osc133_data.' + name)
                                  for name in ['prompt_col', 'cmd_col', 'out_start_col', 'out_end_col', 'exit_status']},
                       'cells': blob(bytes(output))}
            yield {'record': 'grid_end', 'grid': ref, 'rows': header['hsize'] + header['sy']}


def export_owned(context, output):
    """output is the shared ArchiveWriter; the caller owns freeze and release."""
    memory = ProcessMemory(context)
    try:
        memory.assert_input_wait()
        exporter = Exporter(TypedReader(memory), getattr(context, 'process_ref', None), getattr(context, 'pty_ref', None))
        state = exporter.export()
        from .validation import validate, validate_rows
        validate(state)
        state['grid_payload'] = output.add_jsonl('tmux/grids.jsonl.gz', validate_rows(state, exporter.rows()))
        context.assert_owned()
        return state
    finally:
        memory.close()
