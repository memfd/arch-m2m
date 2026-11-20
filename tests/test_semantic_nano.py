"""Public typed-memory fixtures for Nano; no user state or process access."""
import copy
from pathlib import Path
import stat
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from semantic.adapters.nano import adapter as nano


class Arena:
    def __init__(self, base):
        self.base = base
        self.data = bytearray(4 * 1024 * 1024)
        self.next = base + 1024 * 1024

    def read(self, address, size):
        assert self.base <= address <= address + size <= self.base + len(self.data)
        return bytes(self.data[address - self.base:address - self.base + size])

    def write(self, address, data):
        assert self.base <= address <= address + len(data) <= self.base + len(self.data)
        self.data[address - self.base:address - self.base + len(data)] = data

    def allocate(self, size):
        result = self.next
        self.next += (max(size, 1) + 63) // 64 * 64
        return result


class Guard:
    exe_sha256 = nano.ELF_SHA256

    def __init__(self):
        self.checks = []

    def assert_owned(self):
        self.checks.append('owned')

    def assert_quiescent(self):
        self.checks.append('quiescent')

    def assert_boundary(self, name):
        self.checks.append(name)


def stat_fields(dev=5, ino=17):
    return {'st_dev': dev, 'st_ino': ino, 'st_nlink': 1, 'st_mode': stat.S_IFREG | 0o600,
            'st_uid': 0, 'st_gid': 0, 'st_rdev': 0, 'st_size': 4, 'st_blksize': 4096,
            'st_blocks': 8, 'st_atim': {'tv_sec': 1700000000, 'tv_nsec': 11},
            'st_mtim': {'tv_sec': 1700000000, 'tv_nsec': 11},
            'st_ctim': {'tv_sec': 1700000000, 'tv_nsec': 11},
            '__pad0': 0, '__glibc_reserved': [0, 0, 0]}


def context(dev=5, ino=17):
    return {'configuration': {'mode': 'ignore', 'files': [], 'startup_verified': True,
                              'quote_pattern': nano.load_layout()['default_quote_pattern']},
            'locale': 'C.UTF-8', 'speed_encoding': 'numeric_baud',
            'backing_file': {'filename': nano.blob(b'document.txt'), 'path': nano.blob(b'document.txt'),
                             'data': nano.blob(b'a\0b\n'), 'mode': stat.S_IFREG | 0o600,
                             'uid': 0, 'gid': 0, 'bytes': 4, 'mtime_ns': 1700000000000000011,
                             'dev': dev, 'ino': ino, 'stat_fields': stat_fields(dev, ino)}}


def fixture(base=0x10000000):
    layout = nano.load_layout()
    arena = Arena(base)

    def write_field(address, field, value):
        if field['kind'] in {'scalar', 'pointer', 'enum'}:
            arena.write(address, value.to_bytes(field['size'], 'little', signed=field.get('signed', False)))
        elif field['kind'] == 'array':
            for index, item in enumerate(value):
                write_field(address + index * field['element']['size'], field['element'], item)
        else:
            for name, item in value.items():
                member = layout['types'][field['name']]['fields'][name]
                write_field(address + member['offset'], member, item)

    def global_(name, value):
        field = nano.variable(layout, name)
        write_field(base + field['address'], field, value)

    def object_(kind, values):
        address = arena.allocate(layout['types'][kind]['size'])
        for name, value in values.items():
            field = layout['types'][kind]['fields'][name]
            write_field(address + field['offset'], field, value)
        return address

    def string(value):
        address = arena.allocate(len(value) + 1)
        arena.write(address, value + b'\0')
        return address

    top = object_('linestruct', {'data': string(b'a\nb'), 'lineno': 1})
    bottom = object_('linestruct', {'data': string(b''), 'lineno': 2, 'prev': top})
    field = layout['types']['linestruct']['fields']['next']
    write_field(top + field['offset'], field, bottom)
    status = object_('stat', stat_fields())
    main = object_('openfilestruct', {'filename': string(b'document.txt'), 'filetop': top,
                                   'filebot': bottom, 'current': top, 'edittop': top,
                                   'current_x': 1, 'fmt': 1, 'last_action': 21,
                                   'statinfo': status, 'totsize': 4})
    for name in ['next', 'prev']:
        field = layout['types']['openfilestruct']['fields'][name]
        write_field(main + field['offset'], field, main)
    for name in ['openfile', 'startfile']:
        global_(name, main)
    for name, value in [('currmenu', 1), ('we_are_running', 1), ('using_utf8', 1),
                        ('tabsize', 8), ('as_an_at', 1), ('editwincols', 90), ('editwinrows', 21),
                        ('from_x', 2), ('till_x', 16), ('has_more', 1), ('is_shorter', 0), ('sequel_column', 8)]:
        global_(name, value)
    global_('original_state', {'c_iflag': 1280, 'c_oflag': 5, 'c_cflag': 191,
                               'c_lflag': 35387, 'c_line': 0, 'c_cc': [0] * 32,
                               'c_ispeed': 38400, 'c_ospeed': 38400})
    return arena, Guard(), context(), layout


class Target(Arena):
    exe_sha256 = nano.ELF_SHA256

    def __init__(self, state):
        super().__init__(0x70000000)
        self.bias = self.base
        self.witness = copy.deepcopy(state['bootstrap'])
        self.started = False
        layout = nano.load_layout()
        for name, value in state['bootstrap']['geometry'].items():
            field = nano.variable(layout, name)
            self.write(self.base + field['address'], value.to_bytes(field['size'], 'little', signed=field.get('signed', False)))

    def assert_owned(self):
        pass

    def assert_fresh(self):
        nano.need(not self.started, 'already mutated')

    def assert_quiescent(self):
        pass

    def assert_boundary(self, name):
        assert name == 'nano-main-input'

    def mark_import_started(self):
        self.started = True

    def bootstrap_witness(self):
        return copy.deepcopy(self.witness)

    def resolve_syntax(self, name):
        raise AssertionError('Fixture has no syntax')

    def redraw(self):
        # A final short, empty bar clobbers the data row's rendering state.
        for name in ('as_an_at', 'from_x', 'till_x', 'has_more', 'is_shorter', 'sequel_column'):
            field = nano.variable(nano.load_layout(), name)
            self.write(self.base + field['address'], int(name == 'is_shorter').to_bytes(field['size'], 'little'))


class NanoSemanticTests(unittest.TestCase):
    def state(self):
        memory, guard, ctx, _ = fixture()
        result = nano.export_state(memory, memory.base, guard, ctx)
        return result, guard

    def test_export_is_independent_of_source_address_space(self):
        left, _, ctx, _ = fixture(0x10000000)
        right, _, _, _ = fixture(0x30000000)
        a = nano.export_state(left, left.base, Guard(), ctx)
        b = nano.export_state(right, right.base, Guard(), ctx)
        self.assertEqual(nano.canonical(a), nano.canonical(b))
        self.assertNotIn('dev', a['backing_file'])
        self.assertNotIn('ino', a['backing_file'])
        self.assertNotIn('address', a['objects']['object-1'])

    def test_native_plan_relocates_and_rebinds_physical_file_identity(self):
        state, _ = self.state()
        target = Target(state)
        ctx = context(9, 231)
        result = nano.apply_plan(nano.build_plan(state, ctx), target)
        self.assertEqual(result['status'], 'NANO_NATIVE_GRAPH_IMPORTED')
        readback = nano.export_state(target, target.base, target, ctx)
        self.assertEqual(nano.canonical(readback), nano.canonical(state))
        with self.assertRaisesRegex(nano.NanoError, 'already mutated'):
            nano.apply_plan(nano.build_plan(state, ctx), target)

    def test_source_file_change_is_not_hidden(self):
        memory, guard, ctx, _ = fixture()
        ctx['backing_file']['mtime_ns'] += 1
        with self.assertRaisesRegex(nano.NanoError, 'mtime is stale'):
            nano.export_state(memory, memory.base, guard, ctx)

    def test_target_file_change_is_not_hidden(self):
        state, _ = self.state()
        ctx = context(9, 231)
        ctx['backing_file']['data'] = nano.blob(b'evil')
        with self.assertRaisesRegex(nano.NanoError, 'backing file differs'):
            nano.build_plan(state, ctx)

    def test_source_guard_checked_before_and_after(self):
        _, guard = self.state()
        self.assertEqual(guard.checks, ['owned', 'quiescent', 'nano-main-input', 'owned', 'quiescent', 'nano-main-input'])

    def test_corrupt_blob_rejected(self):
        state, _ = self.state()
        key = state['objects'][state['roots']['openfile']['ref']]['fields']['filetop']['ref']
        state['objects'][key]['fields']['data']['sha256'] = '0' * 64
        with self.assertRaisesRegex(nano.NanoError, 'checksum differs'):
            nano.validate(state)

    def test_unknown_pointer_and_dangling_ref_rejected(self):
        for wrong in [{'address': 0x12345678}, {'ref': 'object-999999'}]:
            state, _ = self.state()
            state['objects'][state['roots']['openfile']['ref']]['fields']['current'] = wrong
            with self.assertRaises(nano.NanoError):
                nano.validate(state)

    def test_unknown_fields_and_flags_rejected(self):
        state, _ = self.state()
        state['source_stack'] = 'not allowed'
        with self.assertRaisesRegex(nano.NanoError, 'fields differ'):
            nano.validate(state)
        state, _ = self.state()
        state['globals']['flags'][3] = 1 << 31
        with self.assertRaisesRegex(nano.NanoError, 'Unknown/reserved'):
            nano.validate(state)

    def test_active_editor_subsystem_rejected_before_target_mutation(self):
        state, _ = self.state()
        state['globals']['recording'] = 1
        with self.assertRaisesRegex(nano.NanoError, 'active Nano state'):
            nano.validate(state)

    def test_target_bootstrap_mismatch_precedes_allocations(self):
        state, _ = self.state()
        target = Target(state)
        target.witness['geometry']['editwinrows'] += 1
        before = target.next
        with self.assertRaisesRegex(nano.NanoError, 'bootstrap/configuration/geometry'):
            nano.apply_plan(nano.build_plan(state, context(9, 231)), target)
        self.assertTrue(target.started)  # Native bootstrap query consumes fresh-target permission.
        self.assertEqual(before, target.next)

    def test_quote_regex_provenance_mismatch_rejected(self):
        state, _ = self.state()
        target_context = context(9, 231)
        target_context['configuration']['quote_pattern'] = nano.blob(b'^different> ')
        with self.assertRaisesRegex(nano.NanoError, 'quote provenance differs'):
            nano.build_plan(state, target_context)

    def test_unhandled_persistent_editor_history_is_rejected(self):
        for flag in ['HISTORYLOG', 'POSITIONLOG']:
            state, _ = self.state()
            index = nano.load_layout()['option_names'].index(flag)
            state['globals']['flags'][index // 32] |= 1 << (index % 32)
            state['bootstrap']['flags'] = list(state['globals']['flags'])
            with self.assertRaisesRegex(nano.NanoError, 'persistent-history resource adapter'):
                nano.validate(state)


if __name__ == '__main__':
    unittest.main()
