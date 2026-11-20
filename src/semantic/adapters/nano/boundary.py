"""Read-only qualification of Nano9.3's exact ordinary main-input continuation.

Registers and stack bytes belong to a private, quiesced capture. They are not
semantic payload. The source's full ELF/module profile is checked by its owner;
this verifier additionally pins the control-flow code windows it relies on.
It uses frame pointers, never a heuristic search for plausible stack addresses.
"""
import hashlib
import json
from pathlib import Path
import struct

from .adapter import ELF_SHA256, load_layout, need, variable


def profile():
    result = json.loads(Path(__file__).with_name('boundary-layout.json').read_text())
    need(result['schema'] == 1 and result['nano_sha256'] == ELF_SHA256,
         'Nano boundary profile differs')
    return result


def signed64(value):
    need(type(value) is int and -(1 << 63) <= value < (1 << 64), 'Invalid Nano register value')
    return value - (1 << 64) if value >= (1 << 63) else value


def certify(memory, bias, regs):
    """Return a private boundary certificate or reject an unsupported continuation."""
    data = profile()
    need(all(name in regs for name in ['rip', 'rsp', 'rbp', 'rdi', 'orig_rax', 'rax']),
         'Nano boundary registers are incomplete')
    need(regs['orig_rax'] == 0 and regs['rdi'] == 0 and signed64(regs['rax']) in data['syscall']['restart_rax'],
         'Nano is not in a restartable blocking stdin read')
    stack, frame = regs['rsp'], regs['rbp']
    need(type(stack) is int and type(frame) is int and stack > 0 and stack % 8 == 0,
         'Nano stack register is invalid')
    layout = load_layout()
    flags_field = variable(layout, 'flags')
    raw = bytes(memory.read(bias + flags_field['address'], flags_field['size']))
    need(len(raw) == flags_field['size'], 'Short Nano option read during boundary validation')
    flags = int.from_bytes(raw, 'little')
    raw_sequences = bool(flags & (1 << layout['option_names'].index('RAW_SEQUENCES')))
    expected = [dict(item) for item in data['frames']]
    if raw_sequences:
        expected[0]['return_rva'] = data['ncurses_raw_return_rva']
    bases = {'nano': bias}
    seen = set()
    for index, rule in enumerate(expected):
        need(type(frame) is int and frame % 8 == 0 and stack <= frame <= stack + 1024 * 1024 and frame not in seen,
             'Nano frame chain is absent, cyclic or outside its bounded stack')
        seen.add(frame)
        block = bytes(memory.read(frame, 16))
        need(len(block) == 16, 'Short Nano frame read')
        previous, returned = struct.unpack('<QQ', block)
        module = rule['module']
        if module not in bases:
            base = returned - rule['return_rva']
            need(base > 0 and base % 4096 == 0, 'Nano caller module base is ambiguous')
            header = bytes(memory.read(base, 20))
            need(len(header) == 20 and header[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<H', header, 18)[0] == 62,
                 'Nano caller is not a native x86-64 ELF image')
            bases[module] = base
        need(returned == bases[module] + rule['return_rva'],
             'Nano is not at the registered ordinary main-input call chain')
        signature = data['modules'][module]['signatures'][str(rule['return_rva'])]
        code = bytes(memory.read(bases[module] + signature['offset'], signature['bytes']))
        need(len(code) == signature['bytes'] and hashlib.sha256(code).hexdigest() == signature['sha256'],
             'Nano boundary callsite bytes differ from the qualified runtime')
        if index + 1 < len(expected):
            need(previous > frame, 'Nano frame chain ended before the main entry')
        else:
            need(previous == data['frame_chain_terminal'], 'Nano main-input frame chain has an unexpected suffix')
        frame = previous
    syscall = data['syscall']
    need(regs['rip'] == bases[syscall['module']] + syscall['resume_rva'],
         'Nano read syscall resume PC differs')
    signature = data['modules'][syscall['module']]['signatures']['syscall']
    code = bytes(memory.read(bases[syscall['module']] + signature['offset'], signature['bytes']))
    need(len(code) == signature['bytes'] and hashlib.sha256(code).hexdigest() == signature['sha256'],
         'Nano read wrapper bytes differ')
    return {'status': 'NANO_MAIN_INPUT_BOUNDARY_VERIFIED', 'kind': 'nano-main-input',
            'frame_count': len(expected), 'frame_pointer_chain': True,
            'registered_callsites_verified': True, 'raw_sequences': raw_sequences,
            'source_registers_or_stack_serialized': False}
