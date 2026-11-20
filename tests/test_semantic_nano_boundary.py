"""Frame/callsite admission unit fixtures; real normal/AltV tests are separate."""
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from semantic.adapters.nano import boundary
from semantic.adapters.nano.adapter import NanoError, load_layout, variable


class Memory:
    def __init__(self):
        self.profile = boundary.profile()
        self.bases = {'nano': 0x10000000, 'libncursesw.so.6.6': 0x20000000, 'libc.so.6': 0x30000000}
        self.stack = 0x40000000
        self.blocks = {}
        self.hashes = {}
        for module, base in self.bases.items():
            header = bytearray(20)
            header[:6] = b'\x7fELF\x02\x01'
            struct.pack_into('<H', header, 18, 62)
            self.blocks[(base, 20)] = bytes(header)
            for key, entry in self.profile['modules'][module]['signatures'].items():
                content = (module + ':' + key).encode().ljust(entry['bytes'], b'.')[:entry['bytes']]
                self.blocks[(base + entry['offset'], entry['bytes'])] = content
                self.hashes[content] = entry['sha256']
        for index, entry in enumerate(self.profile['frames']):
            frame = self.stack + 16 + index * 128
            previous = frame + 128 if index + 1 < len(self.profile['frames']) else 0
            returned = self.bases[entry['module']] + entry['return_rva']
            self.blocks[(frame, 16)] = struct.pack('<QQ', previous, returned)
        flags = variable(load_layout(), 'flags')
        self.blocks[(self.bases['nano'] + flags['address'], flags['size'])] = bytes(flags['size'])
        self.regs = {'rip': self.bases['libc.so.6'] + self.profile['syscall']['resume_rva'],
                     'rsp': self.stack, 'rbp': self.stack + 16, 'rdi': 0, 'orig_rax': 0,
                     'rax': (1 << 64) - 512}

    def read(self, address, size):
        return self.blocks[(address, size)]

    def hash_for_fixture(self, data):
        digest = self.hashes[data]
        return type('FixtureHash', (), {'hexdigest': lambda _self: digest})()


class NanoBoundaryTests(unittest.TestCase):
    def test_registered_structural_chain(self):
        memory = Memory()
        with mock.patch.object(boundary.hashlib, 'sha256', side_effect=memory.hash_for_fixture):
            result = boundary.certify(memory, memory.bases['nano'], memory.regs)
        self.assertEqual(result['status'], 'NANO_MAIN_INPUT_BOUNDARY_VERIFIED')
        self.assertEqual(result['frame_count'], 8)

    def test_real_code_hash_check_cannot_be_skipped(self):
        memory = Memory()
        with self.assertRaisesRegex(NanoError, 'callsite bytes differ'):
            boundary.certify(memory, memory.bases['nano'], memory.regs)

    def test_nonblocking_or_wrong_descriptor_rejected(self):
        for key, value in [('rax', 0), ('rax', -11), ('orig_rax', 7), ('rdi', 3)]:
            memory = Memory()
            memory.regs[key] = value
            with self.assertRaisesRegex(NanoError, 'restartable blocking stdin'):
                boundary.certify(memory, memory.bases['nano'], memory.regs)

    def test_other_nano_callsite_is_not_main_input(self):
        memory = Memory()
        frame = memory.stack + 16 + 3 * 128
        next_frame, _ = struct.unpack('<QQ', memory.blocks[(frame, 16)])
        memory.blocks[(frame, 16)] = struct.pack('<QQ', next_frame, memory.bases['nano'] + 0x312dc)
        with mock.patch.object(boundary.hashlib, 'sha256', side_effect=memory.hash_for_fixture):
            with self.assertRaisesRegex(NanoError, 'ordinary main-input call chain'):
                boundary.certify(memory, memory.bases['nano'], memory.regs)

    def test_frame_cycle_rejected(self):
        memory = Memory()
        frame = memory.stack + 16
        _, returned = struct.unpack('<QQ', memory.blocks[(frame, 16)])
        memory.blocks[(frame, 16)] = struct.pack('<QQ', frame, returned)
        with mock.patch.object(boundary.hashlib, 'sha256', side_effect=memory.hash_for_fixture):
            with self.assertRaisesRegex(NanoError, 'ended before'):
                boundary.certify(memory, memory.bases['nano'], memory.regs)


if __name__ == '__main__':
    unittest.main()
