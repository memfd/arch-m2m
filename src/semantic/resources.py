"""Logical Linux resources for the bounded native tmux/Bash/Nano profile."""
import fcntl
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import resource
import re
import stat as stat_module
import struct
import time

from .codec import blob, unblob, logical_id, require
from .errors import UnsupportedState
from .ownership import fields, stat, digest

ROLES = {
    '/usr/bin/tmux': ('tmux', 'f4d25f698c2eae25b742ad8a6d4cb8c7c5309a6ebf586e4e541fc9655de10660'),
    '/usr/bin/bash': ('bash', 'c14c8f498f3be96f076ceb07d65dba584a86dca3c86b5dce65ed0f6cae73358d'),
    '/usr/bin/nano': ('nano', '6e4c1da52005cc20b4d2514382e7a5d416ec0fe3afc9d8d212de0454b12e6e0c'),
}
FULL_ROOT_CAPABILITIES = 0x1ffffffffff


def native_security_xattrs(path, *, follow_symlinks=False, check_parent=True):
    """Admit only an inherited, target-native SELinux label; never transfer it.

    This is not an ACL/LSM policy migration API. A custom per-file label,
    capabilities or any user/ACL attribute require a different resource profile.
    Native same-host checkpoint code records and compares the returned bytes.
    """
    if isinstance(path, int):
        names = os.listxattr(path)
        resolved = Path(os.readlink(f'/proc/self/fd/{path}'))
        read_attribute = lambda name: os.getxattr(path, name)
    else:
        resolved = Path(path)
        names = os.listxattr(resolved, follow_symlinks=follow_symlinks)
        read_attribute = lambda name: os.getxattr(resolved, name, follow_symlinks=follow_symlinks)
    require(set(names) <= {'security.selinux'}, 'User attributes, ACLs or file capabilities are unsupported')
    if not names:
        return {}
    value = read_attribute('security.selinux')
    require(0 < len(value) <= 4096 and value.endswith(b'\0') and b'\0' not in value[:-1] and
            all(32 <= byte < 127 for byte in value[:-1]) and value.count(b':') >= 3,
            'Malformed native SELinux file label')
    if check_parent:
        try:
            inherited = os.getxattr(resolved.parent, 'security.selinux', follow_symlinks=False)
        except OSError as error:
            raise UnsupportedState('Cannot prove the native inherited file label') from error
        require(value == inherited, 'Custom per-file SELinux labels need explicit policy migration')
    # Local native checkpoint callers may inspect directory filename-transition
    # labels, but must demand exact naturally-created equality on the copy.
    return {'security.selinux': value}


def process_lsm_context(pid):
    for name in ['exec', 'fscreate', 'sockcreate', 'keycreate']:
        try:
            override = Path(f'/proc/{pid}/attr/{name}').read_bytes().rstrip(b'\0\n')
        except OSError as error:
            if error.errno in [errno.EINVAL, errno.ENOENT, errno.ENODATA]:
                continue
            raise
        require(not override, 'Per-process LSM overrides require explicit policy migration')
    try:
        value = Path(f'/proc/{pid}/attr/current').read_bytes().rstrip(b'\0\n')
    except OSError as error:
        if error.errno in [errno.EINVAL, errno.ENOENT, errno.ENODATA]:
            return None
        raise
    if not value or value == b'unconfined':
        return value or None
    fields_ = value.split(b':')
    require(len(fields_) >= 4 and fields_[2] in [b'unconfined_t', b'unconfined_service_t'],
            'Confined process LSM policies require a dedicated migration adapter')
    return value


def duplicate(pid, number):
    pidfd = os.pidfd_open(pid)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        result = libc.syscall(438, pidfd, number, 0)
        if result < 0:
            raise OSError(ctypes.get_errno(), 'Cannot duplicate owned descriptor')
        return result
    finally:
        os.close(pidfd)


def descriptor_profile(pid, role):
    """Logical endpoints, not kernel inode IDs or native libevent addresses."""
    rows, pipes = [], {}
    unix = {}
    for line in Path('/proc/net/unix').read_text().splitlines()[1:]:
        fields_ = line.split(maxsplit=7)
        unix[int(fields_[6])] = fields_
    descriptors = list(Path(f'/proc/{pid}/fd').iterdir())
    require(len(descriptors) <= 2048, 'Descriptor count exceeds profile')
    if role in ['bash', 'nano']:
        expected = {'0', '1', '2', '255'} if role == 'bash' else {'0', '1', '2'}
        require({path.name for path in descriptors} == expected,
                'Additional application descriptors require a resource adapter')
    for path in descriptors:
        number = int(path.name)
        info = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/fdinfo/{number}').read_text().splitlines() if ':' in line)
        flags = int(info['flags'], 8)
        link, attributes = os.readlink(path), path.stat()
        record = {'kind': '', 'access': flags & os.O_ACCMODE, 'nonblocking': bool(flags & os.O_NONBLOCK),
                  'cloexec': bool(flags & os.O_CLOEXEC)}
        if stat_module.S_ISCHR(attributes.st_mode):
            if link == '/dev/null':
                require(role == 'tmux' and number in [0, 1, 2], 'Unexpected null descriptor')
                record.update(kind='null', descriptor=number)
            elif re.fullmatch('/dev/pts/[0-9]+', link):
                require(role in ['bash', 'nano'], 'Unexpected server PTY slave')
                record.update(kind='pty-slave', descriptor=number, pty='pty:' + link.rsplit('/', 1)[1])
            elif link in ['/dev/ptmx', '/dev/pts/ptmx']:
                require(role == 'tmux', 'Unexpected application PTY master')
                fd = duplicate(pid, number)
                try:
                    index = struct.unpack('I', fcntl.ioctl(fd, 0x80045430, bytes(4)))[0]
                    for command in [0x80045438, 0x80045439, 0x80045440, 0x541b]:
                        require(struct.unpack('I', fcntl.ioctl(fd, command, bytes(4)))[0] == 0,
                                'PTY packet/lock/exclusive/queued state is unsupported')
                finally:
                    os.close(fd)
                record.update(kind='pty-master', pty='pty:' + str(index))
            else:
                raise UnsupportedState('Unknown character descriptor in application tree')
            require(flags & ~(os.O_ACCMODE | os.O_NONBLOCK | os.O_CLOEXEC | 0x8000) == 0,
                    'Unrepresented character-descriptor flags')
        elif stat_module.S_ISSOCK(attributes.st_mode):
            row = unix.get(attributes.st_ino)
            require(role == 'tmux' and row and len(row) == 8 and row[3] == '00010000',
                    'Connected/external/network sockets are unsupported')
            record.update(kind='listener', path=blob(os.fsencode(row[7])))
        elif stat_module.S_ISFIFO(attributes.st_mode):
            require(role == 'tmux', 'External pipe is unsupported')
            pipes.setdefault(attributes.st_ino, []).append((number, record))
            record.update(kind='self-pipe')
        elif link == 'anon_inode:[eventpoll]':
            require(role == 'tmux', 'Unexpected application event poller')
            record.update(kind='eventpoll')
        else:
            raise UnsupportedState('Unrepresented descriptor type in semantic source')
        rows.append(record)
    for endpoints in pipes.values():
        require(len(endpoints) == 2 and sorted(row['access'] for _, row in endpoints) == [os.O_RDONLY, os.O_WRONLY],
                'Incomplete tmux internal pipe')
        reader = next(number for number, row in endpoints if row['access'] == os.O_RDONLY)
        fd = duplicate(pid, reader)
        try:
            require(struct.unpack('I', fcntl.ioctl(fd, 0x541b, bytes(4)))[0] == 0,
                    'Tmux internal pipe has pending data')
        finally:
            os.close(fd)
    require(len(pipes) <= 1, 'Multiple internal pipes need explicit endpoint roles')
    return sorted(rows, key=lambda value: json_key(value))


def json_key(value):
    from .codec import dumps
    return dumps(value)


def process_id(pid):
    return 'process:' + str(pid)


def file_fingerprint(path, filename=None):
    path = Path(path)
    require(path.resolve(strict=True) == path and path.is_absolute(), 'Backing path must have no symlink components')
    require(stat_module.S_ISREG(path.lstat().st_mode), 'Backing file must be a regular single-link file')
    # O_NONBLOCK also covers a replacement by a FIFO between lstat and open.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOATIME | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat_module.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                0 <= before.st_size <= 16 * 1024 * 1024, 'Backing file exceeds the regular single-link profile')
        native_security_xattrs(stream.fileno())
        data = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
        require(before == after and len(data) == before.st_size, 'Backing file changed during capture')
    raw = {name: getattr(after, name) for name in ['st_dev', 'st_ino', 'st_nlink', 'st_mode', 'st_uid',
                                                 'st_gid', 'st_rdev', 'st_size', 'st_blksize', 'st_blocks']}
    for field in ['st_atim', 'st_mtim', 'st_ctim']:
        value = getattr(after, field + 'e_ns')
        raw[field] = {'tv_sec': value // 1_000_000_000, 'tv_nsec': value % 1_000_000_000}
    return {'filename': blob(os.fsencode(filename) if filename is not None else os.fsencode(path)),
            'path': blob(os.fsencode(path)), 'data': blob(data), 'mode': after.st_mode,
            'uid': after.st_uid, 'gid': after.st_gid, 'bytes': len(data), 'mtime_ns': after.st_mtime_ns,
            'dev': after.st_dev, 'ino': after.st_ino, 'stat_fields': raw}


def seccomp_mode(status):
    """Admit only tasks whose kernel explicitly reports disabled seccomp."""
    require(status.get('Seccomp') == '0', 'Unsupported or unknown seccomp policy')
    require(status.get('Seccomp_filters', '0') == '0', 'Unexpected active seccomp filters')
    return int(status['Seccomp'])


def capture_process(pid, guards):
    guard = guards[pid]
    guard.assert_quiescent()
    proc = stat(pid)
    status = fields(pid)
    mode = seccomp_mode(status)
    executable = os.readlink(f'/proc/{pid}/exe')
    require(executable in ROLES and guard.exe_sha256 == ROLES[executable][1], 'Unsupported process role/ELF')
    require(status['Uid'].split() == status['Gid'].split() == ['0'] * 4 and status['Groups'].split() == ['0'],
            'Only the qualified root credentials profile is supported')
    require(int(status['SigPnd'], 16) == int(status['ShdPnd'], 16) == 0,
            'Pending signals need a separate continuation protocol')
    require(int(status['NoNewPrivs']) == 0, 'NoNewPrivs transition is outside this profile')
    process_lsm_context(pid)
    require(os.readlink(f'/proc/{pid}/ns/user') == os.readlink('/proc/self/ns/user'),
            'A different user namespace needs another credentials adapter')
    require(all(int(status[name], 16) == FULL_ROOT_CAPABILITIES for name in ['CapPrm', 'CapEff', 'CapBnd']) and
            int(status['CapInh'], 16) == int(status['CapAmb'], 16) == 0,
            'A reduced/ambient capability profile needs explicit target credential reconstruction')
    cwd = os.readlink(f'/proc/{pid}/cwd')
    require(cwd == '/' or cwd == '/root' or cwd.startswith('/root/') or cwd == '/home' or cwd.startswith('/home/'),
            'Working directory is outside the admitted filesystem profile')
    require(not cwd.endswith(' (deleted)'), 'Deleted working directory is unsupported')
    argv = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
    if argv[-1:] == [b'']:
        argv.pop()
    environment = Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
    if environment[-1:] == [b'']:
        environment.pop()
    require(len(argv) <= 4096 and sum(map(len, argv)) <= 16 * 1024 * 1024, 'Argument vector exceeds bound')
    require(len(environment) <= 65536 and sum(map(len, environment)) <= 16 * 1024 * 1024,
            'Environment vector exceeds bound')
    return {'id': process_id(pid), 'role': ROLES[executable][0], 'virtual_pid': pid,
            'parent': process_id(proc['ppid']) if proc['ppid'] in guards else None,
            'sid': proc['sid'], 'pgid': proc['pgid'], 'foreground_pgid': proc['tpgid'],
            'pty': 'pty:' + str(os.minor(proc['tty_nr'])) if proc['tty_nr'] else None,
            'cwd': blob(os.fsencode(cwd)), 'argv': [blob(value) for value in argv],
            'startup_environment': [blob(value) for value in environment],
            'exe_sha256': guard.exe_sha256, 'umask': int(status['Umask'], 8), 'seccomp_mode': mode,
            'descriptors': descriptor_profile(pid, ROLES[executable][0]),
            'rlimits': {str(number): list(resource.prlimit(pid, number)) for number in range(16)},
            'nice': os.getpriority(os.PRIO_PROCESS, pid), 'scheduler': os.sched_getscheduler(pid),
            'scheduler_priority': os.sched_getparam(pid).sched_priority,
            'oom_score_adj': int(Path(f'/proc/{pid}/oom_score_adj').read_text()),
            'signal_masks': {name: status[name] for name in ['SigBlk', 'SigIgn', 'SigCgt']},
            'capabilities': {name: status[name] for name in ['CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb']}}


def capture_tty(pid, index):
    descriptor = os.open(f'/proc/{pid}/fd/0', os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    try:
        value = os.fstat(descriptor)
        require(stat_module.S_ISCHR(value.st_mode) and os.minor(value.st_rdev) == index,
                'Process input is not its declared PTY')
        termios = fcntl.ioctl(descriptor, 0x5401, bytes(36))
        locked = fcntl.ioctl(descriptor, 0x5456, bytes(36))
        require(locked == bytes(36), 'Locked termios needs a separate resource profile')
        require(struct.unpack('I', fcntl.ioctl(descriptor, 0x541b, bytes(4)))[0] == 0,
                'PTY has unread input; capture refused')
        discipline = struct.unpack('I', fcntl.ioctl(descriptor, 0x5424, bytes(4)))[0]
        require(discipline == 0, 'Only the native N_TTY line discipline is supported')
        dimensions = struct.unpack('HHHH', fcntl.ioctl(descriptor, 0x5413, bytes(8)))
        member = stat(pid)
        require(member['tty_nr'] == value.st_rdev and member['tpgid'] > 0,
                'Frozen member controlling-terminal identity differs')
        # A reopened slave is not the controller's controlling terminal:
        # TIOCGPGRP/TIOCGSID can correctly return ENOTTY in that session.
        # /proc supplies the frozen task's kernel session/foreground values.
        return {'id': 'pty:' + str(index), 'index': index,
                'geometry': dict(zip(['rows', 'cols', 'xpixel', 'ypixel'], dimensions)),
                'termios': {'flags': list(struct.unpack('<IIII', termios[:16])),
                            'line': termios[16], 'cc': blob(termios[17:36])},
                'foreground_pgid': member['tpgid'], 'session': member['sid']}
    finally:
        os.close(descriptor)


def validate_graph(graph, *, allow_unattested=False):
    require(isinstance(graph, dict) and type(graph.get('schema')) is int, 'Unsupported resource schema')
    legacy = graph['schema'] == 1
    if legacy:
        require(allow_unattested, 'Resource schema 1 lacks source seccomp evidence; recapture with the current tool')
    else:
        require(graph['schema'] == 2, 'Unsupported resource schema')
    require(set(graph) == {'schema', 'root', 'processes', 'ptys', 'files', 'clocks'}, 'Unknown resource graph fields')
    require(isinstance(graph['clocks'], dict) and set(graph['clocks']) == {'monotonic_ns', 'boottime_ns'} and
            all(type(value) is int and 0 < value < 1 << 63 for value in graph['clocks'].values()),
            'Invalid logical clock anchors')
    nodes, ttys = graph.get('processes'), graph.get('ptys')
    require(isinstance(nodes, list) and 1 <= len(nodes) <= 256 and isinstance(ttys, list) and len(ttys) <= 64,
            'Resource graph bounds differ')
    by_id = {node['id']: node for node in nodes}
    require(len(by_id) == len(nodes), 'Duplicate process reference')
    by_pid = {node['virtual_pid']: node for node in nodes}
    require(len(by_pid) == len(nodes) and all(type(pid) is int and 1 < pid < 2 ** 22 for pid in by_pid),
            'Invalid or duplicate virtual PID')
    masters = [node for node in nodes if node['role'] == 'tmux']
    require(len(masters) == 1 and masters[0]['id'] == graph.get('root') and masters[0]['parent'] is None,
            'Exactly one root tmux is required')
    ptys = {tty['id']: tty for tty in ttys}
    require(len(ptys) == len(ttys) and len({tty['index'] for tty in ttys}) == len(ttys), 'Duplicate PTY')
    for tty in ttys:
        require(set(tty) == {'id', 'index', 'geometry', 'termios', 'foreground_pgid', 'session'},
                'Unknown or incomplete PTY fields')
        logical_id(tty['id'])
        require(type(tty['index']) is int and 0 <= tty['index'] < 64, 'PTY index outside the initial profile')
        require(set(tty['geometry']) == {'rows', 'cols', 'xpixel', 'ypixel'} and
                all(type(v) is int and 0 <= v <= 65535 for v in tty['geometry'].values()) and
                tty['geometry']['rows'] > 0 and tty['geometry']['cols'] > 0, 'Invalid PTY geometry')
        require(set(tty['termios']) == {'flags', 'line', 'cc'}, 'Unknown termios fields')
        require(tty['foreground_pgid'] in by_pid and tty['session'] in by_pid, 'External PTY group/session')
        require(len(tty['termios']['flags']) == 4 and all(type(x) is int and 0 <= x < 1 << 32
                                                       for x in tty['termios']['flags']), 'Invalid termios flags')
        require(len(unblob(tty['termios']['cc'], 19)) == 19 and 0 <= tty['termios']['line'] <= 255,
                'Invalid termios character encoding')
    process_fields = {'id', 'role', 'virtual_pid', 'parent', 'sid', 'pgid', 'foreground_pgid', 'pty',
                      'cwd', 'argv', 'startup_environment', 'exe_sha256', 'umask', 'descriptors', 'rlimits',
                      'nice', 'scheduler', 'scheduler_priority', 'oom_score_adj', 'signal_masks', 'capabilities'}
    if not legacy:
        process_fields.add('seccomp_mode')
    for node in nodes:
        require(set(node) == process_fields, 'Unknown or incomplete process resource fields')
        if not legacy:
            require(type(node['seccomp_mode']) is int and node['seccomp_mode'] == 0,
                    'Unsupported source seccomp policy')
        logical_id(node['id'])
        require(node['role'] in ['tmux', 'bash', 'nano'], 'Unsupported application kind')
        require(node['exe_sha256'] == next(value[1] for value in ROLES.values() if value[0] == node['role']),
                'Application role has an unqualified executable')
        require(type(node['umask']) is int and 0 <= node['umask'] <= 0o777, 'Invalid process umask')
        require(type(node['nice']) is int and -20 <= node['nice'] <= 19, 'Invalid process nice level')
        require(node['scheduler'] in [0, 3, 5] and node['scheduler_priority'] == 0,
                'Realtime scheduling needs another resource profile')
        require(type(node['oom_score_adj']) is int and -1000 <= node['oom_score_adj'] <= 1000,
                'Invalid OOM adjustment')
        require(isinstance(node['rlimits'], dict) and set(node['rlimits']) == {str(i) for i in range(16)},
                'Incomplete resource limits')
        for limits in node['rlimits'].values():
            require(isinstance(limits, list) and len(limits) == 2 and
                    all(type(v) is int and -1 <= v < 1 << 63 for v in limits), 'Invalid resource limit')
            require(limits[1] == -1 or 0 <= limits[0] <= limits[1], 'Soft resource limit exceeds hard limit')
        for kind, expected in [('signal_masks', {'SigBlk', 'SigIgn', 'SigCgt'}),
                               ('capabilities', {'CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'})]:
            require(set(node[kind]) == expected and all(isinstance(v, str) and
                    re.fullmatch('[0-9a-f]{16}', v) for v in node[kind].values()), 'Invalid kernel mask fields')
        require(all(int(node['capabilities'][name], 16) == FULL_ROOT_CAPABILITIES
                    for name in ['CapPrm', 'CapEff', 'CapBnd']) and
                int(node['capabilities']['CapInh'], 16) == int(node['capabilities']['CapAmb'], 16) == 0,
                'Unimplemented target capability transformation')
        seen, current = set(), node
        while current['parent'] is not None:
            require(current['id'] not in seen and current['parent'] in by_id, 'Broken/cyclic process ancestry')
            seen.add(current['id'])
            current = by_id[current['parent']]
        require(current['id'] == graph['root'], 'Process is outside the root tree')
        if node['role'] == 'tmux':
            require(node['pty'] is None and node['sid'] == node['pgid'] == node['virtual_pid'],
                    'Root tmux must be its own non-terminal session/group leader')
        else:
            require(node['pty'] in ptys, 'Application PTY is absent')
            tty = ptys[node['pty']]
            require(node['sid'] == tty['session'] and node['foreground_pgid'] == tty['foreground_pgid'],
                    'PTY session/foreground relationships differ')
            require(node['pgid'] in by_pid and node['sid'] in by_pid, 'External process group/session')
            require(by_pid[node['sid']]['sid'] == node['sid'] and
                    by_pid[node['pgid']]['pgid'] == node['pgid'], 'Session/group leader is inconsistent')
        if node['role'] == 'nano':
            require(by_id[node['parent']]['role'] == 'bash', 'Nano must have an in-tree Bash parent')
            parent = by_id[node['parent']]
            require(node['cwd'] == parent['cwd'] and node['umask'] == parent['umask'],
                    'A parent cwd/umask changed after child launch needs a separate constructor protocol')
        cwd = unblob(node['cwd'], 4096)
        require(b'\0' not in cwd and cwd.startswith(b'/') and os.path.normpath(cwd) == cwd and
                (cwd in [b'/', b'/root', b'/home'] or cwd.startswith((b'/root/', b'/home/'))),
                'Working directory is outside the canonical resource profile')
        for vector in ['argv', 'startup_environment']:
            require(isinstance(node[vector], list) and len(node[vector]) <= 65536, 'Invalid process byte vector')
            for value in node[vector]:
                require(b'\0' not in unblob(value, 16 * 1024 * 1024), 'NUL in process argument/environment')
            require(sum(value['bytes'] for value in node[vector]) <= 16 * 1024 * 1024, 'Process vector exceeds total bound')
        require(isinstance(node['descriptors'], list) and len(node['descriptors']) <= 2048,
                'Descriptor profile is invalid')
        for descriptor in node['descriptors']:
            require(isinstance(descriptor, dict) and descriptor.get('kind') in
                    ['null', 'pty-slave', 'pty-master', 'listener', 'self-pipe', 'eventpoll'],
                    'Unknown descriptor endpoint role')
            kind = descriptor['kind']
            extras = {'null': {'descriptor'}, 'pty-slave': {'descriptor', 'pty'}, 'pty-master': {'pty'},
                      'listener': {'path'}, 'self-pipe': set(), 'eventpoll': set()}[kind]
            require(set(descriptor) == {'kind', 'access', 'nonblocking', 'cloexec'} | extras,
                    'Unknown descriptor metadata')
            require(type(descriptor['access']) is int and descriptor['access'] in [0, 1, 2] and
                    type(descriptor['nonblocking']) is type(descriptor['cloexec']) is bool,
                    'Invalid descriptor flags')
            if 'pty' in descriptor:
                require(descriptor['pty'] in ptys, 'Descriptor refers to an absent PTY')
            if 'descriptor' in descriptor:
                require(type(descriptor['descriptor']) is int and descriptor['descriptor'] in [0, 1, 2, 255],
                        'Unsupported fixed descriptor number')
            if kind == 'listener':
                name = unblob(descriptor['path'], 4096)
                require(name.startswith(b'/') and b'\0' not in name, 'Invalid listener pathname')
        fixed = [d for d in node['descriptors'] if 'descriptor' in d]
        if node['role'] in ['bash', 'nano']:
            expected_numbers = {0, 1, 2, 255} if node['role'] == 'bash' else {0, 1, 2}
            require(len(fixed) == len(node['descriptors']) == len(expected_numbers) and
                    {d['descriptor'] for d in fixed} == expected_numbers,
                    'Incomplete standard application descriptor coverage')
            require(all(d['kind'] == 'pty-slave' and d['pty'] == node['pty'] and d['access'] == os.O_RDWR and
                        not d['nonblocking'] and d['cloexec'] == (d['descriptor'] == 255) for d in fixed),
                    'Application descriptors differ from native constructor profile')
        else:
            require(len(fixed) == 3 and {d['descriptor'] for d in fixed} == {0, 1, 2} and
                    all(d['kind'] == 'null' and d['access'] == os.O_RDWR and not d['cloexec'] and
                        not d['nonblocking'] for d in fixed),
                    'Incomplete server standard descriptor coverage')
            require(sum(d['kind'] == 'listener' for d in node['descriptors']) == 1,
                    'Exactly one managed tmux listener is required')
            masters = [d['pty'] for d in node['descriptors'] if d['kind'] == 'pty-master']
            require(len(masters) == len(set(masters)) and set(masters) == set(ptys),
                    'Tmux master endpoints do not cover the terminal graph')
    files = graph['files']
    require(isinstance(files, list) and len(files) <= 1024, 'Saved file bound exceeded')
    paths, total = set(), 0
    for record in files:
        require(isinstance(record, dict) and record.get('kind') in ['absent', 'regular'], 'Invalid saved file kind')
        path = unblob(record['path'], 4096)
        require(path not in paths and b'\0' not in path and os.path.normpath(path) == path and
                path.startswith((b'/root/', b'/home/')), 'Invalid/duplicate saved file path')
        paths.add(path)
        if record['kind'] == 'absent':
            require(set(record) == {'kind', 'path'}, 'Absent file has unrecognized fields')
        else:
            require(set(record) == {'kind', 'path', 'mode', 'uid', 'gid', 'mtime_ns', 'data'},
                    'Saved file metadata differs')
            data = unblob(record['data'], 16 * 1024 * 1024)
            total += len(data)
            require(type(record['mode']) is int and stat_module.S_ISREG(record['mode']) and
                    record['mode'] & 0o7000 == 0, 'Special saved file permissions are unsupported')
            require(record['uid'] == record['gid'] == 0 and type(record['mtime_ns']) is int and
                    record['mtime_ns'] >= 0, 'Invalid saved file owner/time')
    require(total <= 64 * 1024 * 1024, 'Saved files exceed total byte bound')
    return graph


def capture_graph(root_pid, guards):
    nodes = [capture_process(pid, guards) for pid in sorted(guards)]
    terminals = {}
    for node in nodes:
        if node['pty']:
            index = int(node['pty'].split(':')[1])
            value = capture_tty(node['virtual_pid'], index)
            if node['pty'] in terminals:
                require(terminals[node['pty']] == value, 'Shared PTY state differs between members')
            terminals[node['pty']] = value
    def offsets(pid):
        result = {}
        for line in Path(f'/proc/{pid}/timens_offsets').read_text().splitlines():
            name, seconds, nanos = line.split()
            result[name] = int(seconds) * 1_000_000_000 + int(nanos)
        return result
    require(os.readlink('/proc/self/ns/time') == os.readlink('/proc/self/ns/time_for_children'),
            'Clock observer has an unentered child time namespace')
    own, target = offsets('self'), offsets(root_pid)
    clocks = {'monotonic_ns': time.clock_gettime_ns(time.CLOCK_MONOTONIC) - own['monotonic'] + target['monotonic'],
              'boottime_ns': time.clock_gettime_ns(time.CLOCK_BOOTTIME) - own['boottime'] + target['boottime']}
    return validate_graph({'schema': 2, 'root': process_id(root_pid),
                           'processes': nodes, 'ptys': list(terminals.values()), 'files': [], 'clocks': clocks})


def compare_graphs(expected, actual):
    """Compare effective resources; startup argv/environment are provenance.

    Bash user variables/environment are verified by its semantic adapter. Nano
    startup environment is separately verified before hydration. Kernel argv
    deliberately describes the fresh neutral constructor, not a replayed shell
    command. These omissions are explicit, not a whole-kernel-identity claim.
    """
    validate_graph(expected)
    validate_graph(actual)
    differences = []
    left = {row['id']: row for row in expected['processes']}
    right = {row['id']: row for row in actual['processes']}
    if set(left) != set(right):
        differences.append('process-membership')
    for identifier in left.keys() & right.keys():
        for key in set(left[identifier]) - {'argv', 'startup_environment'}:
            if left[identifier][key] != right[identifier][key]:
                differences.append(identifier + '.' + key)
    first = {row['id']: row for row in expected['ptys']}
    second = {row['id']: row for row in actual['ptys']}
    if first != second:
        differences.append('ptys')
    if expected['files'] != actual['files']:
        differences.append('files')
    return {'status': 'RESOURCES_VERIFIED' if not differences else 'RESOURCE_DIFFERENCES',
            'differences': differences,
            'constructor_metadata': ['argv', 'startup_environment'],
            'pty_largefile_policy': 'I/O-equivalent; O_LARGEFILE not part of logical endpoint flags'}


def apply_kernel_resources(graph, guards):
    """Fresh target only; application-owned globals/signals are adapter work."""
    validate_graph(graph)
    for node in graph['processes']:
        guard = guards[node['virtual_pid']]
        guard.assert_unpublished_target()
        require(guard.pid == node['virtual_pid'] and guard.exe_sha256 == node['exe_sha256'],
                'Target guard differs from resource application identity')
    for node in graph['processes']:
        seccomp_mode(fields(guards[node['virtual_pid']].pid))
    for node in graph['processes']:
        guard = guards[node['virtual_pid']]
        for number, limits in node['rlimits'].items():
            resource.prlimit(guard.pid, int(number), tuple(limits))
        os.setpriority(os.PRIO_PROCESS, guard.pid, node['nice'])
        os.sched_setscheduler(guard.pid, node['scheduler'], os.sched_param(node['scheduler_priority']))
        Path(f'/proc/{guard.pid}/oom_score_adj').write_text(str(node['oom_score_adj']))
    for tty in graph['ptys']:
        member = next(node for node in graph['processes'] if node['pty'] == tty['id'])
        guard = guards[member['virtual_pid']]
        guard.assert_unpublished_target()
        descriptor = os.open(f'/proc/{guard.pid}/fd/0', os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        try:
            native = struct.pack('<IIII', *tty['termios']['flags']) + bytes([tty['termios']['line']]) + unblob(tty['termios']['cc'], 19)
            fcntl.ioctl(descriptor, 0x5402, native)
            size = tty['geometry']
            fcntl.ioctl(descriptor, 0x5414, struct.pack('HHHH', *[size[k] for k in ['rows', 'cols', 'xpixel', 'ypixel']]))
        finally:
            os.close(descriptor)
