"""Read-only, pinned tmux 3.8 memory access. No ptrace or inferior calls."""
import hashlib
import json
import os
from pathlib import Path

PROFILE_PATH = Path(__file__).with_name('profile38.json')


class TmuxStateError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise TmuxStateError(message)


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


class ProcessMemory:
    """The orchestrator owns the freeze/identity guard for this process."""
    def __init__(self, context):
        self.context = context
        require(callable(getattr(context, 'assert_owned', None)), 'An ownership/freezer guard is required')
        context.assert_owned()
        self.pid = int(context.pid)
        self.profile = json.loads(PROFILE_PATH.read_text())
        require(digest('/proc/%d/exe' % self.pid) == self.profile['elf_sha256'], 'Unsupported tmux ELF')
        require(len(list(Path('/proc/%d/task' % self.pid).iterdir())) == 1, 'Multithreaded tmux is unsupported')
        self.maps = []
        executable = os.stat('/proc/%d/exe' % self.pid)
        bases = []
        libevent_seen = False
        for line in Path('/proc/%d/maps' % self.pid).read_text().splitlines():
            fields = line.split(maxsplit=5)
            low, high = (int(x, 16) for x in fields[0].split('-'))
            self.maps.append((low, high, fields[1]))
            device = tuple(int(x, 16) for x in fields[3].split(':'))
            if (fields[2] == '00000000' and int(fields[4]) == executable.st_ino and
                    device == (os.major(executable.st_dev), os.minor(executable.st_dev))):
                bases.append(low)
            if len(fields) == 6 and fields[5].startswith('/usr/lib/libevent_core-'):
                require(digest('/proc/%d/root' % self.pid + fields[5]) == self.profile['libevent_core_sha256'],
                        'Unsupported libevent ABI')
                libevent_seen = True
        require(len(bases) == 1 and libevent_seen, 'Native tmux/libevent mappings were not identified')
        self.bias = bases[0]
        self.fd = os.open('/proc/%d/mem' % self.pid, os.O_RDONLY | os.O_CLOEXEC)
        try:
            context.assert_owned()
        except BaseException:
            os.close(self.fd)
            self.fd = None
            raise

    def read(self, address, size):
        require(type(address) is int and type(size) is int and address >= 0 and 0 <= size <= 128 * 1024 * 1024,
                'Invalid bounded memory read')
        if size == 0:
            return b''
        require(any(low <= address and address + size <= high and 'r' in access for low, high, access in self.maps),
                'Memory range is not within a readable mapping')
        data = os.pread(self.fd, size, address)
        require(len(data) == size, 'Short process memory read')
        return data

    def cstring(self, address, limit=16 * 1024 * 1024):
        if not address:
            return None
        result = bytearray()
        while len(result) <= limit:
            end = next((high for low, high, access in self.maps if low <= address < high and 'r' in access), None)
            require(end is not None, 'String leaves readable mappings')
            chunk = self.read(address, min(256, end - address, limit + 1 - len(result)))
            terminator = chunk.find(b'\0')
            if terminator >= 0:
                return bytes(result) + chunk[:terminator]
            result.extend(chunk)
            address += len(chunk)
        raise TmuxStateError('String exceeds the export bound')

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        self.context.assert_owned()

    def assert_input_wait(self):
        fields = Path('/proc/%d/syscall' % self.pid).read_text().split()
        require(fields and fields[0].isdigit(), 'tmux is not in a blocked native input syscall')
        number = int(fields[0])
        if number in {7, 23, 232, 270, 271, 281, 441}:
            return
        rule = self.profile['restart_poll']
        require(number == rule['syscall'] and len(fields) == 9,
                'tmux must be at a native poll/select/epoll input boundary')
        path = '/proc/%d/root' % self.pid + rule['module']
        require(digest(path) == rule['module_sha256'], 'Restarted poll libc differs')
        inode = os.stat(path)
        bases = []
        for line in Path('/proc/%d/maps' % self.pid).read_text().splitlines():
            row = line.split(maxsplit=5)
            device = tuple(int(value, 16) for value in row[3].split(':'))
            if (row[2] == '00000000' and int(row[4]) == inode.st_ino and
                    device == (os.major(inode.st_dev), os.minor(inode.st_dev))):
                bases.append(int(row[0].split('-')[0], 16))
        require(len(bases) == 1, 'Restarted poll module base is ambiguous')
        verify_restart_poll(self, bases[0], int(fields[-1], 0), rule)


def verify_restart_poll(memory, base, resume_pc, rule):
    """219 alone is insufficient: prove the pinned poll syscall return site."""
    require(resume_pc == base + rule['resume_rva'], 'restart_syscall is not the registered poll continuation')
    code = memory.read(base + rule['code_offset'], rule['code_bytes'])
    require(hashlib.sha256(code).hexdigest() == rule['code_sha256'], 'Restarted poll callsite bytes differ')


class TypedReader:
    def __init__(self, memory, profile=None):
        self.mem = memory
        self.profile = profile or json.loads(PROFILE_PATH.read_text())
        self.bias = memory.bias

    def field(self, typ, name):
        try:
            return self.profile['types'][typ]['fields'][name]
        except KeyError as error:
            raise TmuxStateError('Registered layout lacks ' + typ + '.' + name) from error

    def address(self, address, typ, name):
        return address + self.field(typ, name)['offset']

    def raw(self, address, typ, name):
        field = self.field(typ, name)
        return self.mem.read(address + field['offset'], field['size'])

    def value(self, address, typ, name):
        field = self.field(typ, name)
        require(field['kind'] in ['integer', 'bool', 'enum', 'pointer'], 'Non-scalar field requires a typed decoder')
        raw = self.raw(address, typ, name)
        if field.get('bit_size'):
            return (int.from_bytes(raw, 'little') >> field['bit_offset']) & ((1 << field['bit_size']) - 1)
        unsigned = (field['kind'] == 'pointer' or 'unsigned' in field['type'] or
                    field['type'].startswith(('u_', 'uint')) or field['type'] in ['size_t', 'key_code', 'utf8_char'])
        return int.from_bytes(raw, 'little', signed=not unsigned)

    def scalars(self, address, typ, names):
        return {name: self.value(address, typ, name) for name in names}

    def ptr(self, address):
        return int.from_bytes(self.mem.read(address, 8), 'little')

    def global_address(self, name):
        try:
            return self.bias + self.profile['globals'][name]['rva']
        except KeyError as error:
            raise TmuxStateError('Registered layout lacks global ' + name) from error

    def global_pointer(self, name):
        return self.ptr(self.global_address(name))

    def global_integer(self, name):
        entry = self.profile['globals'][name]
        require(entry['size'] in [1, 2, 4, 8], 'Global is not an integer scalar')
        return int.from_bytes(self.mem.read(self.global_address(name), entry['size']), 'little')

    def string(self, address, typ, field):
        return self.mem.cstring(self.value(address, typ, field))

    def tree(self, root, typ, entry, limit=100000):
        seen, output, pending = set(), [], [root]
        while pending:
            address = pending.pop()
            if not address:
                continue
            require(address not in seen and len(seen) < limit, 'Tree cycle or object bound in ' + typ)
            seen.add(address)
            output.append(address)
            pending.extend(self.value(address, typ, entry + '.' + side) for side in ['rbe_right', 'rbe_left'])
        return output

    def queue(self, root, typ, entry, limit=100000):
        seen, output = set(), []
        while root:
            require(root not in seen and len(seen) < limit, 'Queue cycle or object bound in ' + typ)
            seen.add(root)
            output.append(root)
            root = self.value(root, typ, entry + '.tqe_next')
        return output
