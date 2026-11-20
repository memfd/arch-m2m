"""Read only a guarded frozen application's mappings; never attach a debugger."""
import os
from pathlib import Path

from .errors import InvalidState, OwnershipError


class ProcMemory:
    def __init__(self, pid, guard):
        self.pid = int(pid)
        self.guard = guard
        guard.assert_owned()
        guard.assert_quiescent()
        self.maps = []
        for line in Path(f'/proc/{self.pid}/maps').read_text().splitlines():
            fields = line.split(maxsplit=5)
            lo, hi = (int(v, 16) for v in fields[0].split('-'))
            self.maps.append((lo, hi, fields[1], fields))
        self.fd = os.open(f'/proc/{self.pid}/mem', os.O_RDONLY | os.O_CLOEXEC)
        try:
            guard.assert_owned()
        except BaseException:
            os.close(self.fd)
            self.fd = None
            raise

    def read(self, address, size):
        if type(address) is not int or type(size) is not int or address < 0 or not 0 <= size <= 256 * 1024 * 1024:
            raise InvalidState('Invalid memory read bounds')
        if size == 0:
            return b''
        result = bytearray()
        while size:
            mapping = next((row for row in self.maps if row[0] <= address < row[1] and 'r' in row[2]), None)
            if mapping is None:
                raise InvalidState('Read outside a readable registered mapping')
            n = min(size, mapping[1] - address)
            block = os.pread(self.fd, n, address)
            if len(block) != n:
                raise InvalidState('Short source memory read')
            result.extend(block)
            address += n
            size -= n
        return bytes(result)

    def cstring(self, address, maximum=16 * 1024 * 1024):
        if not address:
            raise InvalidState('Null string pointer needs an explicit null representation')
        result = bytearray()
        while len(result) < maximum:
            mapping = next((row for row in self.maps if row[0] <= address < row[1] and 'r' in row[2]), None)
            if mapping is None:
                raise InvalidState('String leaves readable memory')
            block = self.read(address, min(4096, maximum - len(result), mapping[1] - address))
            marker = block.find(b'\0')
            if marker >= 0:
                return bytes(result) + block[:marker]
            result.extend(block)
            address += len(block)
        raise InvalidState('Unterminated or oversized source string')

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()
