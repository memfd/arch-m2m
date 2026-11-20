"""Public synthetic tmux-state tests; no user checkpoint or live PID is read."""
import copy
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from semantic.adapters.tmux import validation
from semantic.adapters.tmux.binary import write_native_grids
from semantic.adapters.tmux.constructor import construct_owned, layout_string
from semantic.adapters.tmux.exporter import Exporter
from semantic.adapters.tmux.memory import PROFILE_PATH, TypedReader, TmuxStateError, verify_restart_poll
from semantic.adapters.tmux.state import SCHEMA, blob, unblob, encode_cell, decode_cells, command_text

PROFILE = json.loads(PROFILE_PATH.read_text())


def public_cell():
    return {'attr': 0, 'flags': 0, 'fg': 8, 'bg': 8, 'us': 8,
            'data': blob(b' '), 'have': 1, 'width': 1, 'link': 0}


def command(name=b'display-message', argument=b'public synthetic fixture'):
    return {'name': blob(name), 'flags': [], 'arguments': [{'string': blob(argument)}],
            'group': 1, 'list_group': 1, 'parse_flags': 0, 'file': None, 'line': 0}


def public_state():
    objects = {}
    for index, scope in enumerate([1, 2, 4]):
        entries = []
        for name, definition in PROFILE['option_definitions'].items():
            if not definition['scope'] & scope:
                continue
            typ = definition['type']
            entry = {'name': blob(name.encode()), 'type': typ, 'table_flags': definition['flags'],
                     'user_defined': False, 'fire_count': 0, 'fire_time': 0}
            if definition['flags'] & 1:
                entry['array'] = []
            elif typ == 0:
                entry['value'] = {'string': blob(b'')}
            elif typ == 2:
                entry['value'] = {'key': {'kind': 'code', 'code': 2 << 32, 'modifiers': 0, 'flags': 0}}
            elif typ == 5:
                entry['value'] = {'number': 0, 'choice': blob(definition['choices'][0].encode())}
            elif typ == 6:
                entry['value'] = {'commands': []}
            else:
                entry['value'] = {'number': 8 if typ == 3 else definition['minimum'] if typ == 1 else 0}
            entries.append(entry)
        objects['options:' + str(index)] = {'kind': 'options', 'parent': None, 'entries': entries}
    for index, parent in [(3, 1), (4, 2), (5, 4)]:
        objects['options:' + str(index)] = {'kind': 'options', 'parent': 'options:' + str(parent), 'entries': []}
    for index in range(2):
        objects['environment:' + str(index)] = {'kind': 'environment', 'entries': []}
    for index, (sx, sy) in enumerate([(8, 3), (1, 1)]):
        screen = {name: 0 for name in validation.INTEGER_FIELDS['screen']}
        screen.update(kind='screen', title=blob(b'public'), path=None, grid='grid:' + str(index), saved_grid=None,
                      saved_cell=public_cell(), progress_bar={'state': 0, 'progress': 0}, hyperlinks_next_inner=1,
                      tabs=blob(bytes((sx + 7) // 8)), title_stack=[], selection=None, ccolour=8, default_ccolour=8,
                      rlower=sy - 1)
        objects['screen:' + str(index)] = screen
    pane = {name: 0 for name in validation.INTEGER_FIELDS['pane']}
    pane.update(kind='pane', native_id=7, sx=8, sy=3, window='window:5', options='options:5', base='screen:0',
                status_screen='screen:1', active_screen='screen:0', process='process:101', pty='pty:2',
                argv=[blob(b'/usr/bin/bash')], shell=blob(b'/usr/bin/bash'), cwd=blob(b'/root/public'), searchstr=None,
                offsets={'offset': 0, 'pipe_offset': 0}, palette={'fg': 8, 'bg': 8, 'palette': None, 'default_palette': None})
    for name in ['cached_gc', 'cached_active_gc', 'border_gc', 'active_border_gc']:
        pane[name] = public_cell()
    pane['parser'] = {name: 0 for name in ['old_cx', 'old_cy', 'old_mode', 'input_end', 'utf8started', 'ch', 'flags']}
    pane['parser']['state'] = 'ground'
    for name in ['cell', 'old_cell']:
        pane['parser'][name] = {'set': 0, 'g0set': 0, 'g1set': 0, 'cell': public_cell()}
    for name in ['utf8data', 'last']:
        pane['parser'][name] = {'data': blob(b''), 'size': 0, 'have': 0, 'width': 0}
    objects['pane:7'] = pane
    objects['layout:0'] = {'kind': 'layout', 'type': 2, 'flags': 0, 'geometry': {'sx': 8, 'sy': 3, 'xoff': 0, 'yoff': 0},
                           'pane': 'pane:7', 'children': []}
    window = {name: 0 for name in validation.INTEGER_FIELDS['window']}
    window.update(kind='window', native_id=5, sx=8, sy=3, name=blob(b'public'), old_layout=None,
                  options='options:4', active='pane:7', layout='layout:0', panes=['pane:7'], last_panes=[], z_index=['pane:7'],
                  inside_cell=public_cell(), outside_cell=public_cell())
    for name in ['name_time', 'activity_time', 'creation_time']:
        window[name] = {'tv_sec': 1, 'tv_usec': 0}
    objects['window:5'] = window
    session = {name: 0 for name in validation.INTEGER_FIELDS['session']}
    session.update(kind='session', native_id=3, name=blob(b'public'), cwd=blob(b'/root/public'), options='options:3',
                   environment='environment:1', links=[{'index': 0, 'window': 'window:5', 'flags': 0}], current=0, last=[], termios=None)
    for name in ['creation_time', 'last_attached_time', 'activity_time', 'last_activity_time']:
        session[name] = {'tv_sec': 1, 'tv_usec': 0}
    objects['session:3'] = session
    grids = [{'id': 'grid:' + str(index), 'flags': 1, 'sx': sx, 'sy': sy, 'hscrolled': 0, 'hsize': 0, 'hlimit': 20,
              'scroll_added': 0, 'scroll_collected': 0, 'scroll_generation': 0} for index, (sx, sy) in enumerate([(8, 3), (1, 1)])]
    return {'schema': SCHEMA, 'schema_version': 1, 'adapter': 'tmux-3.8', 'objects': objects,
            'sessions': ['session:3'], 'windows': ['window:5'], 'panes': ['pane:7'], 'screens': ['screen:0', 'screen:1'],
            'global_options': {'global_options': 'options:0', 'global_s_options': 'options:1', 'global_w_options': 'options:2'},
            'global_environment': 'environment:0', 'key_tables': [], 'paste_buffers': [], 'messages': [],
            'prompt_history': [[], []], 'configuration_files': [], 'start_time': {'tv_sec': 1, 'tv_usec': 0},
            'counters': {'next_session_id': 4, 'next_window_id': 6, 'next_window_pane_id': 8, 'next_active_point': 1,
                         'paste_next_index': 0, 'paste_next_order': 0, 'paste_num_automatic': 0, 'message_next': 0},
            'grids': grids, 'coverage': {'source_calls_executed': False, 'source_addresses_exported': False,
                                        'native_callbacks_recreated': True, 'all_allocated_cells': True}}


def narrow_window(horizontal):
    """A valid 3x2 horizontal pair or 1x5 vertical triple of panes."""
    state = public_state()
    objects = state['objects']
    window = objects['window:5']
    count = 2 if horizontal else 3
    width, height = (3, 2) if horizontal else (1, 5)
    pane_width, pane_height = (1, 2) if horizontal else (1, 1)
    panes = [f'pane:{7 + i}' for i in range(count)]
    leaves = [f'layout:{1 + i}' for i in range(count)]
    window.update(sx=width, sy=height, panes=panes, z_index=list(panes))
    root = objects['layout:0']
    root.update(type=0 if horizontal else 1, pane=None, children=leaves)
    root['geometry'].update(sx=width, sy=height)
    original = copy.deepcopy(objects['pane:7'])
    for i, (ref, leaf) in enumerate(zip(panes, leaves)):
        pos = {'sx': pane_width, 'sy': pane_height,
               'xoff': i * 2 if horizontal else 0, 'yoff': 0 if horizontal else i * 2}
        objects[leaf] = {'kind': 'layout', 'type': 2, 'pane': ref, 'children': [], 'flags': 0, 'geometry': pos}
        pane = copy.deepcopy(original)
        objects[ref] = pane
        options = f'options:{5+i}'
        pane.update(native_id=7+i, options=options, process=f'process:{101+i}', pty=f'pty:{2+i}', **pos)
        objects[options] = copy.deepcopy(objects['options:5'])
        for k, field in enumerate(['base', 'status_screen']):
            ident = 2*i+k
            screen_id, grid_id = f'screen:{ident}', f'grid:{ident}'
            screen = copy.deepcopy(objects[f'screen:{k}'])
            screen['grid'] = grid_id
            objects[screen_id] = screen
            pane[field] = screen_id
            grid = copy.deepcopy(state['grids'][k]); grid['id'] = grid_id
            if k == 0:
                grid.update(sx=pane_width, sy=pane_height)
                screen.update(tabs=blob(bytes((pane_width+7)//8)), rlower=pane_height-1)
                pane['active_screen'] = screen_id
            if i == 0:
                state['grids'][ident] = grid
            else:
                state['grids'].append(grid)
                state['screens'].append(screen_id)
    state['panes'] = panes
    state['counters']['next_window_pane_id'] = 7+count
    return state


def empty_rows(state):
    for grid in state['grids']:
        yield {'record': 'grid', **grid}
        for index in range(grid['hsize'] + grid['sy']):
            yield {'record': 'row', 'grid': grid['id'], 'index': index, 'cellused': 0, 'cellsize': 0, 'flags': 0, 'time': 0,
                   'osc133': {'prompt_col': 0, 'cmd_col': 0, 'out_start_col': 0, 'out_end_col': 0, 'exit_status': 0},
                   'cells': blob(b'')}
        yield {'record': 'grid_end', 'grid': grid['id'], 'rows': grid['hsize'] + grid['sy']}


class SparseMemory:
    bias = 0
    def __init__(self):
        self.data = {}
        self.next = 0x300000
    def allocate(self, size):
        where = self.next; self.next += size + 64
        self.write(where, bytes(size))
        return where
    def write(self, where, data):
        self.data.update({where + offset: value for offset, value in enumerate(data)})
    def read(self, where, size):
        return bytes(self.data[where + index] for index in range(size))
    def value(self, where, typ, field, value):
        desc = PROFILE['types'][typ]['fields'][field]
        self.write(where + desc['offset'], value.to_bytes(desc['size'], 'little', signed=value < 0))


class TmuxSemanticTests(unittest.TestCase):
    def test_complete_synthetic_graph_and_empty_rows(self):
        state = public_state()
        self.assertEqual(validation.validate(state)['panes'], 1)
        self.assertEqual(len(list(validation.validate_rows(state, empty_rows(state)))), 8)

    def test_missing_global_option_is_rejected(self):
        state = public_state(); state['objects']['options:0']['entries'].pop()
        with self.assertRaisesRegex(TmuxStateError, 'builtin option coverage'):
            validation.validate(state)

    def test_wrong_reference_and_native_id_collision_are_rejected(self):
        state = public_state(); state['objects']['pane:7']['window'] = 'window:999'
        with self.assertRaises(TmuxStateError): validation.validate(state)
        state = public_state(); state['counters']['next_window_pane_id'] = 7
        with self.assertRaisesRegex(TmuxStateError, 'counter would collide'): validation.validate(state)

    def test_address_like_unknown_field_is_not_accepted(self):
        state = public_state(); state['objects']['pane:7']['parser']['handler_address'] = 0x7ffff0010000
        with self.assertRaisesRegex(TmuxStateError, 'Unknown parser field'): validation.validate(state)

    def test_target_expression_fields_accept_only_typed_metadata(self):
        state = public_state()
        state['objects']['session:3']['creation_time'] = {'tv_sec; call system("bad")': 0, 'tv_usec': 0}
        with self.assertRaisesRegex(TmuxStateError, 'timeval'): validation.validate(state)
        state = public_state()
        state['objects']['options:0']['entries'][0]['fire_count'] = '0; call system("bad")'
        with self.assertRaisesRegex(TmuxStateError, 'Integer'): validation.validate(state)

    def test_malformed_member_types_are_clean_validation_errors(self):
        state = public_state(); state['grids'] = 7
        with self.assertRaises(TmuxStateError): validation.validate(state)

    def test_mutated_blob_digest_is_rejected(self):
        state = public_state(); state['objects']['session:3']['name']['sha256'] = '0' * 64
        with self.assertRaisesRegex(TmuxStateError, 'digest'): validation.validate(state)

    def test_option_parent_cycle_is_rejected(self):
        state = public_state(); state['objects']['options:3']['parent'] = 'options:3'
        with self.assertRaisesRegex(TmuxStateError, 'cycle'): validation.validate(state)

    def test_shared_grid_ownership_is_rejected(self):
        state = public_state(); state['objects']['screen:1']['grid'] = 'grid:0'
        state['objects']['screen:1']['tabs'] = blob(b'\0')
        with self.assertRaisesRegex(TmuxStateError, 'Grid ownership'): validation.validate(state)

    def test_grid_stream_incompleteness_and_trailing_cell_bytes(self):
        state = public_state(); rows = list(empty_rows(state)); rows.pop()
        with self.assertRaisesRegex(TmuxStateError, 'incomplete'): list(validation.validate_rows(state, rows))
        rows = list(empty_rows(state)); rows[1]['cells'] = blob(b'extra')
        with self.assertRaisesRegex(TmuxStateError, 'Trailing bytes'): list(validation.validate_rows(state, rows))

    def test_zero_width_rgb_and_raw_non_utf8_cell_roundtrip(self):
        values = [{'attr': 1, 'flags': 4, 'fg': 0x20c2238, 'bg': 8, 'us': 0, 'width': 0, 'link': 0, 'data': b''},
                  {'attr': 0, 'flags': 0, 'fg': 8, 'bg': 8, 'us': 8, 'width': 1, 'link': 0, 'data': b'\xff'}]
        wire = b''.join(encode_cell(value) for value in values)
        self.assertEqual(list(decode_cells(wire, 2)), values)

    def test_hyperlink_cell_rejected_instead_of_dropped(self):
        value = {'attr': 0, 'flags': 0, 'fg': 8, 'bg': 8, 'us': 8, 'width': 1, 'link': 4, 'data': b'x'}
        with self.assertRaisesRegex(TmuxStateError, 'Hyperlink'): encode_cell(value)

    def test_native_fatal_utf8_width_is_rejected_before_import(self):
        value = {'attr': 0, 'flags': 0, 'fg': 8, 'bg': 8, 'us': 8, 'width': 255, 'link': 0, 'data': b'x'}
        with self.assertRaisesRegex(TmuxStateError, 'Cell width'): encode_cell(value)
        with self.assertRaises(TmuxStateError):
            validation.validate_key({'kind': 'unicode', 'data': blob(b'x'), 'width': 255, 'modifiers': 0, 'flags': 0})

    def test_restart_syscall_requires_exact_pinned_poll_site(self):
        memory = SparseMemory(); base = 0x10000000; rule = PROFILE['restart_poll']
        memory.write(base + rule['code_offset'], bytes.fromhex('4531c94531c04531d2b8070000000f05'))
        verify_restart_poll(memory, base, base + rule['resume_rva'], rule)
        with self.assertRaisesRegex(TmuxStateError, 'poll continuation'):
            verify_restart_poll(memory, base, base + rule['resume_rva'] + 1, rule)
        memory.write(base + rule['code_offset'], b'\x90')
        with self.assertRaisesRegex(TmuxStateError, 'callsite bytes'):
            verify_restart_poll(memory, base, base + rule['resume_rva'], rule)

    def test_unicode_key_decodes_cache_index_to_bytes(self):
        memory = SparseMemory(); reader = TypedReader(memory, PROFILE)
        item = memory.allocate(PROFILE['types']['utf8_item']['size'])
        memory.value(item, 'utf8_item', 'index', 37); memory.value(item, 'utf8_item', 'size', 4)
        memory.write(item + reader.field('utf8_item', 'data')['offset'], '🤖'.encode())
        memory.write(reader.global_address('utf8_index_tree'), item.to_bytes(8, 'little'))
        exporter = Exporter(reader)
        value = exporter.key((4 << 24) | (3 << 29) | 37 | (0x20 << 40))
        self.assertEqual(value, {'kind': 'unicode', 'data': blob('🤖'.encode()), 'width': 2,
                                 'modifiers': 0x20 << 40, 'flags': 0})
        self.assertNotIn('code', value)
        self.assertEqual(exporter.utf8_value(4, 0x80), (b'    ', 4))

    def test_unicode_cache_code_cannot_be_reused_as_numeric_key(self):
        with self.assertRaisesRegex(TmuxStateError, 'cache code'):
            validation.validate_key({'kind': 'code', 'code': (4 << 24) | (3 << 29) | 37, 'modifiers': 0, 'flags': 0})

    def test_dormant_command_quoting_and_unknown_fields(self):
        value = command(b'run-shell', b"printf '%s' '$(touch /never-execute)' ; true")
        encoded = command_text([value])
        self.assertIn(b"'\\''", encoded)
        self.assertIn(b'$(touch /never-execute)', encoded)
        self.assertTrue(encoded.startswith(b"'run-shell' -- '"))
        value['machine_callback'] = 0x7ffff0000010
        with self.assertRaisesRegex(TmuxStateError, 'Unknown parsed command'): command_text([value])

    def test_native_wire_is_streamed_and_layout_uses_target_ids(self):
        state = public_state()
        self.assertEqual(layout_string(state, 'layout:0', {'pane:7': 42}), '8x3,0,0,42')
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'grids.gz'
            order = write_native_grids(state, empty_rows(state), path)
            self.assertEqual(order, ['grid:0', 'grid:1'])
            with gzip.open(path, 'rb') as stream:
                self.assertEqual(stream.read(12), b'TMX38S1\0' + struct.pack('<I', 2))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(shutil.which('gcc'), 'Native bridge compile requires a C compiler and zlib headers')
    def test_constructor_can_split_tight_windows_then_restore_exact_layout(self):
        class Constructor:
            pid = 100
            fresh_target = True
            workdir = '/root'
            def __init__(self):
                self.sizes = {}
                self.layouts = []
            def assert_owned(self):
                pass
            def run_tmux(self, args):
                if args[0] == 'new-session':
                    self.width = int(args[args.index('-x')+1])
                    self.height = int(args[args.index('-y')+1])-1
                    self.sizes[0] = self.width
                    return '100|$0|@0|%0|101|/dev/pts/0'
                if args[0] == 'resize-window':
                    self.width = int(args[args.index('-x')+1])
                    self.height = int(args[args.index('-y')+1])
                if args[0] == 'split-window':
                    self_id = int(args[args.index('-t')+1][1:])
                    available = self.sizes[self_id]
                    size = int(args[args.index('-l')+1])
                    if '-h' not in args or not (1 <= size <= available-2):
                        raise AssertionError('tmux cannot fit both panes and their divider')
                    self.sizes[self_id] = available - size - 1
                    child = len(self.sizes)
                    self.sizes[child] = size
                    return f'100|$0|@0|%{child}|{101+child}|/dev/pts/{child}'
                if args[0] == 'select-layout':
                    self.layouts.append(args[-1])
                return ''

        for horizontal in (True, False):
            state = narrow_window(horizontal)
            context = Constructor()
            mapping = construct_owned(context, state)
            window = state['objects']['window:5']
            self.assertEqual((context.width,context.height), (window['sx'],window['sy']))
            self.assertEqual(list(mapping['panes']), window['panes'])
            expected = layout_string(state, window['layout'], mapping['panes'])
            self.assertEqual(context.layouts[-1].split(',', 1)[1], expected)

    def test_native_bridge_compiles_with_checked_abi(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(['gcc', '-shared', '-fPIC', '-O2', '-march=x86-64', '-mtune=generic',
                                     '-std=c11', '-Wall', '-Wextra', '-Werror',
                                     str(ROOT / 'src/semantic/adapters/tmux/grid_native.c'), '-lz', '-o', str(Path(temporary) / 'bridge.so')],
                                    capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())


if __name__ == '__main__':
    unittest.main()
