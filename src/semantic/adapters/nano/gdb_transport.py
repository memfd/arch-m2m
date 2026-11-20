"""GDB-owned transport for a newly created Nano target (MIT).

Import this module only in a batch GDB whose auto-loading/debuginfod are off.
The caller must pass a guard tied to a fresh PID/start/boot/namespace identity.
No address or native allocation plan returned here belongs in an archive.
"""
from .adapter import (ELF_SHA256, NanoError, bootstrap_witness, load_layout,
                      need, variable)
from .boundary import certify


class GdbNanoTarget:
    def __init__(self, gdb, guard, bias, *, begin_import):
        self.gdb = gdb
        self.guard = guard
        self.bias = bias
        self.exe_sha256 = ELF_SHA256
        self.layout = load_layout()
        self.inferior = gdb.selected_inferior()
        need(self.inferior.pid == guard.pid, 'Selected GDB inferior differs from fresh Nano target')
        self._begin = begin_import
        self._started = False
        self._boundary_checked = False
        self.assert_owned()

    def assert_owned(self):
        self.guard.assert_owned()
        need(self.inferior.pid == self.guard.pid and self.guard.exe_sha256 == ELF_SHA256,
             'Nano transport ownership changed')

    def assert_fresh(self):
        self.guard.assert_fresh()
        need(not self._started, 'Nano hydration is not replayable after mutation starts')
        if not self._boundary_checked:
            registers = {name: int(self.gdb.parse_and_eval('$' + name))
                         for name in ['rip', 'rsp', 'rbp', 'rdi', 'orig_rax', 'rax']}
            certify(self, self.bias, registers)
            self._boundary_checked = True

    def mark_import_started(self):
        self.assert_fresh()
        self._begin()
        self._started = True

    def read(self, address, size):
        self.assert_owned()
        return bytes(self.inferior.read_memory(address, size))

    def write(self, address, data):
        self.assert_owned()
        need(self._started, 'Nano write before the fresh-target transaction was consumed')
        self.inferior.write_memory(address, data)

    def allocate(self, size):
        self.assert_owned()
        need(self._started and 0 < size <= 256 * 1024 * 1024, 'Invalid Nano native allocation')
        result = int(self.gdb.parse_and_eval('(void *)calloc((unsigned long)1,(unsigned long)%d)' % size))
        need(result > 0, 'Nano native calloc failed')
        return result

    def bootstrap_witness(self):
        self.assert_owned()
        locale = self.gdb.parse_and_eval('(char *)setlocale(6,(char *)0)').string()
        return bootstrap_witness(self, self.bias, locale)

    def resolve_syntax(self, name):
        self.assert_owned()
        fields = self.layout['types']['syntaxtype']['fields']
        root = variable(self.layout, 'syntaxes')
        pointer = int.from_bytes(self.read(self.bias + root['address'], 8), 'little')
        visited = set()
        matches = []
        while pointer:
            need(pointer not in visited and len(visited) < 10000, 'Nano native syntax chain is invalid')
            visited.add(pointer)
            text_pointer = int.from_bytes(self.read(pointer + fields['name']['offset'], 8), 'little')
            data = bytearray()
            while True:
                value = self.read(text_pointer + len(data), 1)
                if value == b'\0':
                    break
                data += value
                need(len(data) <= 1048576, 'Nano syntax name exceeds bound')
            if bytes(data) == name:
                matches.append(pointer)
            pointer = int.from_bytes(self.read(pointer + fields['next']['offset'], 8), 'little')
        need(len(matches) == 1, 'Nano target syntax name is absent or ambiguous')
        return matches[0]

    def redraw(self):
        self.assert_owned()
        function = self.bias + self.layout['functions']['draw_all_subwindows']['address']
        self.gdb.execute('call ((void (*)(void))%d)()' % function, to_string=True)
        self.gdb.parse_and_eval('(int)doupdate()')
