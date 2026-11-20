"""Native CRIU qualification after semantic migration (MIT).

These images belong to the already-native target. They are never put into the
portable semantic archive. The caller supplies an independent semantic verifier;
CRIU exit0 alone never produces a verified qualification result.
"""
import base64
import fcntl
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

from .factory import Factory, identity, namespaces, sha, stat_pid, write_private
from ..codec import unblob
from ..errors import OwnershipError, UnsupportedState
from ..ownership import CaptureFreeze, ProcessGuard
from ..resources import (capture_graph, compare_graphs, file_fingerprint, validate_graph,
                         native_security_xattrs, process_lsm_context)

CRIU_SHA = 'c3c65750454f56299318f8458959144e0d1e79c5ff9824232fed9b0abc69835d'
RESTORE_MARKER = 'semantic-native-checkpoint-restore-v1\n'
BASE = Path('/work/semantic/native')
HOST_BASE = Path('/srv/arch-m2m/semantic')
SUPPORTED_MODES = ('lab', 'host-private')
MAX_FILES = 8192
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_FS_BYTES = 128 * 1024 * 1024


def need(value, message):
    if not value:
        raise OwnershipError(message)


def read(path):
    return json.loads(Path(path).read_text())


def code_root():
    return Path(__file__).resolve().parents[2]


def owned_host_root():
    need(HOST_BASE.resolve(strict=True) == HOST_BASE and
         (HOST_BASE / 'OWNER').read_text() == 'arch-m2m-semantic-state-v1\n',
         'Semantic host state root is not owned')
    return HOST_BASE


def factory_mode(factory):
    factory.assert_owned()
    if factory.case.parent == BASE and 'service_unit' not in factory.owner:
        need(b'/work/tools/lab_init.py' in Path('/proc/1/cmdline').read_bytes().split(b'\0'),
             'Lab checkpoint requires its dedicated outer namespace')
        return 'lab'
    need(factory.case.parent == owned_host_root() / 'instances' and
         factory.owner.get('private_home') is True and
         factory.owner.get('service_unit') == 'arch-m2m-semantic-' + factory.case.name + '.service' and
         os.readlink('/proc/1/exe') == '/usr/lib/systemd/systemd',
         'Native host checkpoint requires an owned private-home Factory')
    return 'host-private'


def mode_scope(mode):
    if mode == 'lab':
        return BASE
    need(mode == 'host-private', 'Unsupported native checkpoint mode')
    return owned_host_root()


def application_group(case, mode):
    case = Path(case)
    if mode == 'lab':
        return Path('/sys/fs/cgroup') / (case.name + '-apps')
    need(mode == 'host-private' and re.fullmatch('[a-z][a-z0-9_-]{0,63}', case.name),
         'Invalid owned host instance name')
    return Path('/sys/fs/cgroup/system.slice') / ('arch-m2m-semantic-' + case.name + '.service') / 'apps'


def freeze(group, value):
    group = Path(group)
    before = identity(group)
    (group / 'cgroup.freeze').write_text(str(value))
    deadline = time.monotonic() + 10
    while 'frozen ' + str(value) not in (group / 'cgroup.events').read_text():
        need(identity(group) == before and time.monotonic() < deadline, 'Owned native-checkpoint freezer did not settle')
        time.sleep(.01)


def validate_ctty(graph):
    validate_graph(graph)
    rows = {row['virtual_pid']: row for row in graph['processes']}
    for row in rows.values():
        if row['pty'] is None:
            need(row['role'] == 'tmux', 'Non-server task intentionally lacking ctty is unsupported')
            continue
        leader = rows.get(row['sid'])
        need(leader is not None and leader['virtual_pid'] == leader['sid'] and leader['pty'] == row['pty'],
             'early-ctty requires a proven in-tree leader and identical member ctty')
    return {'status': 'EXPLICIT_SOURCE_CTTY_GRAPH_VERIFIED', 'members': len(rows)}


def verify_criu(runtime):
    runtime = Path(runtime).resolve(strict=True)
    need(runtime == BASE / 'criu-runtime' or runtime == HOST_BASE / 'runtime/criu-runtime',
         'Native checkpoint runtime is outside owned software scope')
    if runtime.is_relative_to(HOST_BASE):owned_host_root()
    need(sha(runtime / 'bin/criu') == CRIU_SHA, 'Unqualified CRIU binary')
    metadata = read(runtime / 'runtime-manifest.json')
    need(metadata['binary_sha256'] == CRIU_SHA, 'CRIU closure manifest differs')
    need(sha(metadata['interpreter']['path']) == metadata['interpreter']['sha256'], 'CRIU interpreter differs')
    for entry in metadata['libraries']:
        path = Path(entry['runtime_file'])
        need(not path.is_absolute() and '..' not in path.parts, 'Unsafe CRIU library path')
        actual = runtime / path
        need(actual.stat().st_size == entry['bytes'] and sha(actual) == entry['sha256'], 'CRIU library differs')
    expected = '#!/bin/sh\ncriu_private_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\nexport LD_LIBRARY_PATH="$criu_private_root/lib"\nexec "$criu_private_root/bin/criu" "$@"\n'
    need((runtime / 'run-criu').read_text() == expected, 'CRIU launcher differs')
    return runtime


def encoded_native_xattrs(path):
    """Local native proof only; labels are never put in semantic bundles."""
    return {name: base64.b64encode(value).decode('ascii')
            for name, value in native_security_xattrs(path, follow_symlinks=False, check_parent=False).items()}


def process_security(pid):
    # Admission remains limited to no LSM or a registered unconfined context.
    process_lsm_context(pid)
    result = {}
    for name in ['current', 'exec', 'fscreate', 'sockcreate', 'keycreate']:
        try:
            value = Path(f'/proc/{pid}/attr/{name}').read_bytes()
        except OSError as error:
            if error.errno not in [errno.EINVAL, errno.ENOENT, errno.ENODATA, errno.EOPNOTSUPP]:
                raise
            result[name] = None
        else:
            need(len(value) <= 4096, 'Native process security context exceeds bound')
            result[name] = base64.b64encode(value).decode('ascii')
    return result


def filesystem_inventory(root, *, skip_socket=None):
    root = Path(root)
    need(root.is_dir() and not root.is_symlink(), 'Native case filesystem root differs')
    entries, total = {}, 0
    for path in sorted(root.rglob('*')):
        need(len(entries) < MAX_FILES, 'Native case filesystem entry bound exceeded')
        info = path.lstat()
        attributes = encoded_native_xattrs(path)
        relative = str(path.relative_to(root))
        entry = {'mode': info.st_mode, 'uid': info.st_uid, 'gid': info.st_gid, 'native_xattrs': attributes}
        if stat.S_ISDIR(info.st_mode):
            entry['kind'] = 'directory'
        elif stat.S_ISREG(info.st_mode):
            need(info.st_nlink == 1 and info.st_size <= MAX_FILE_BYTES,
                 'Native case contains an unsupported file dependency')
            total += info.st_size
            need(total <= MAX_FS_BYTES, 'Native case filesystem byte bound exceeded')
            entry.update(kind='regular', bytes=info.st_size, sha256=sha(path), mtime_ns=info.st_mtime_ns)
        elif stat.S_ISLNK(info.st_mode):
            target = os.readlink(path)
            need('\0' not in target, 'Invalid native filesystem symlink')
            entry.update(kind='symlink', target=target, mtime_ns=info.st_mtime_ns)
        elif stat.S_ISSOCK(info.st_mode) and relative == skip_socket:
            continue
        else:
            raise UnsupportedState('Unexpected IPC/device in private native case filesystem: ' + relative)
        entries[relative] = entry
    return entries


def copy_filesystem(source, target, inventory):
    source, target = Path(source), Path(target)
    target.mkdir(mode=0o700)
    for relative, entry in inventory.items():
        name = Path(relative)
        need(not name.is_absolute() and '..' not in name.parts, 'Native filesystem path escapes copy')
        old, new = source / name, target / name
        need(new.parent.resolve(strict=False).is_relative_to(target), 'Native filesystem copy follows a directory symlink')
        new.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if entry['kind'] == 'directory':
            new.mkdir(exist_ok=True)
            new.chmod(stat.S_IMODE(entry['mode']))
        elif entry['kind'] == 'regular':
            need(old.is_file() and not old.is_symlink() and sha(old) == entry['sha256'], 'Native source file changed')
            descriptor = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(descriptor, 'wb') as output:
                need(encoded_native_xattrs(new) == entry['native_xattrs'],
                     'Copied file inherited another native security label; relabelling is not allowed')
                with old.open('rb') as incoming:shutil.copyfileobj(incoming, output)
            new.chmod(stat.S_IMODE(entry['mode']))
            os.utime(new, ns=(entry['mtime_ns'], entry['mtime_ns']))
            need(sha(new) == entry['sha256'], 'Native filesystem copy differs')
        elif entry['kind'] == 'symlink':
            new.symlink_to(entry['target'])
            os.utime(new, ns=(entry['mtime_ns'], entry['mtime_ns']), follow_symlinks=False)
        else:
            raise OwnershipError('Unknown native filesystem record')
        need(encoded_native_xattrs(new) == entry['native_xattrs'],
             'Copied entry inherited another native security label; relabelling is not allowed')
        os.chown(new, entry['uid'], entry['gid'], follow_symlinks=False)
    need(filesystem_inventory(target) == inventory, 'Native copied filesystem metadata differs')


def file_profile(pids):
    # Source-only reuse of the already qualified native mapping reader.
    from runtime.runtime_file_profile import capture
    return capture(pids)


def capture_declared_files(records):
    actual = []
    for record in records:
        path = Path(os.fsdecode(unblob(record['path'])))
        if record['kind'] == 'absent':
            need(not path.exists() and not path.is_symlink(), 'Declared absent native file now exists')
            actual.append(dict(record))
        else:
            value = file_fingerprint(path)
            actual.append({'kind': 'regular', 'path': record['path'],
                           **{key: value[key] for key in ['mode', 'uid', 'gid', 'mtime_ns', 'data']}})
    return actual


def app_clocks(pid):
    def offsets(task):
        values = {}
        for line in Path(f'/proc/{task}/timens_offsets').read_text().splitlines():
            name, seconds, nanos = line.split()
            values[name] = int(seconds) * 1_000_000_000 + int(nanos)
        return values
    own, other = offsets('self'), offsets(pid)
    return {'monotonic_ns': time.clock_gettime_ns(time.CLOCK_MONOTONIC) - own['monotonic'] + other['monotonic'],
            'boottime_ns': time.clock_gettime_ns(time.CLOCK_BOOTTIME) - own['boottime'] + other['boottime']}


def nano_cache(pid):
    from ..adapters.nano.adapter import load_layout, variable
    layout = load_layout()
    exe = os.stat(f'/proc/{pid}/exe')
    bases = []
    for line in Path(f'/proc/{pid}/maps').read_text().splitlines():
        parts = line.split()
        device = tuple(int(x, 16) for x in parts[3].split(':'))
        if parts[2] == '00000000' and int(parts[4]) == exe.st_ino and device == (os.major(exe.st_dev), os.minor(exe.st_dev)):
            bases.append(int(parts[0].split('-')[0], 16))
    need(len(bases) == 1, 'Native Nano mapping base differs')
    descriptor = os.open(f'/proc/{pid}/mem', os.O_RDONLY | os.O_CLOEXEC)
    try:
        def integer(address, size=8):
            data = os.pread(descriptor, size, address)
            need(len(data) == size, 'Short native Nano cache read')
            return int.from_bytes(data, 'little')
        fields = layout['types']['openfilestruct']['fields']
        opened = integer(bases[0] + variable(layout, 'openfile')['address'])
        need(opened > 0, 'Native Nano has no buffer')
        pointer = integer(opened + fields['statinfo']['offset'])
        need(pointer > 0, 'Native Nano backing cache absent')
        filename = integer(opened + fields['filename']['offset'])
        name = bytearray()
        while len(name) < 4096:
            item = os.pread(descriptor, 1, filename + len(name))
            need(len(item) == 1, 'Short native Nano filename read')
            if item == b'\0':
                break
            name += item
        need(name and len(name) < 4096, 'Native Nano filename exceeds profile')
        path = os.fsdecode(bytes(name))
        if not os.path.isabs(path):
            path = os.path.normpath(os.path.join(os.readlink(f'/proc/{pid}/cwd'), path))
        fingerprint = file_fingerprint(Path(path), filename=bytes(name))
        raw = os.pread(descriptor, layout['types']['stat']['size'], pointer)
        need(len(raw) == 144, 'Native Nano stat ABI differs')
        return {'pid': pid, 'pointer': pointer, 'cache_base64': base64.b64encode(raw).decode(),
                'file': fingerprint, 'layout_sha256': sha(Path(__file__).parents[1] / 'adapters/nano/layout.json')}
    finally:
        os.close(descriptor)


def rebind_nano(saved):
    from ..adapters.nano.adapter import load_layout
    current = nano_cache(saved['pid'])
    need(current['pointer'] == saved['pointer'] and current['cache_base64'] == saved['cache_base64'],
         'Restored Nano cache bytes/pointer differ before the scoped rebind')
    for key in ['filename', 'path', 'data', 'mode', 'uid', 'gid', 'bytes', 'mtime_ns']:
        need(current['file'][key] == saved['file'][key], 'Restored Nano backing file changed: ' + key)
    layout = load_layout()
    old = base64.b64decode(saved['cache_base64'], validate=True)
    raw = bytearray(old)
    fields = layout['types']['stat']['fields']
    supplied = current['file']['stat_fields']
    for name, value in supplied.items():
        field = fields[name]
        if field['kind'] == 'struct':
            for nested, number in value.items():
                member = layout['types'][field['name']]['fields'][nested]
                offset = field['offset'] + member['offset']
                raw[offset:offset + member['size']] = number.to_bytes(member['size'], 'little', signed=member.get('signed', False))
        else:
            raw[field['offset']:field['offset'] + field['size']] = value.to_bytes(field['size'], 'little', signed=field.get('signed', False))
    descriptor = os.open(f"/proc/{saved['pid']}/mem", os.O_RDWR | os.O_CLOEXEC)
    try:
        need(os.pwrite(descriptor, raw, current['pointer']) == len(raw) and
             os.pread(descriptor, len(raw), current['pointer']) == raw, 'Scoped Nano cache rebind failed')
    finally:
        os.close(descriptor)
    return {'pid': saved['pid'], 'status': 'NATIVE_NANO_CACHE_REBOUND', 'bytes_written': len(raw),
            'backing_content_verified': True}


def remove_new_criu_cache_artifact(path):
    """The pinned CRIU leaves an empty .tmp on non-tmpfs /run (upstream bug).

    Call only when absence was established before this operation, under the
    source case's exclusive checkpoint lock and while its applications freeze.
    """
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_mode == stat.S_IFREG | 0o600 and
         info.st_uid == 0 and info.st_gid == 0 and info.st_nlink == 1 and info.st_size == 0,
         'Unexpected file at CRIU temporary-cache path')
    path.unlink()


def _snapshot_inner(case, checkpoint):
    case, checkpoint = Path(case), Path(checkpoint)
    cfg = read(checkpoint / 'operation.json')
    owner = read(case / 'constructor-owner.json')
    need(sha(case / 'constructor-owner.json') == cfg['owner_sha256'] and owner['phase'] == 'supervising',
         'Native source owner changed or constructor is not sealed')
    need(namespaces('self')['pid'] == owner['inner_namespaces']['pid'] and os.getpid() != 1,
         'Native snapshot worker must be inside the owned source namespace')
    need(sha('/proc/1/exe') == owner['supervisor_exe_sha256'] and
         os.fsencode(case) in Path('/proc/1/cmdline').read_bytes().split(b'\0'), 'Native source PID1 differs')
    graph = cfg['resource_graph']
    validate_ctty(graph)
    pids = [row['virtual_pid'] for row in graph['processes']]
    group = Path(read(case / 'clock-proof.json')['app_cgroup'])
    mode = cfg['mode']
    need(group == application_group(case, mode), 'Native source cgroup is outside owned scope')
    if mode == 'host-private':
        need(owner.get('private_home') is True and owner.get('service_unit') == group.parent.name,
             'Host source filesystem/cgroup ownership differs')
    guards = [ProcessGuard(row['virtual_pid'], expected_exe_sha256=row['exe_sha256'], group=group)
              for row in graph['processes']]
    runtime = verify_criu(cfg['criu_runtime'])
    try:
        with CaptureFreeze(group, guards):
            current = capture_graph(owner['root_pid'], {guard.pid: guard for guard in guards})
            current['files'] = capture_declared_files(graph['files'])
            need(compare_graphs(graph, current)['status'] == 'RESOURCES_VERIFIED', 'Native target resources changed before dump')
            mappings = file_profile(pids)
            logical_socket = owner['socket']
            skip = 'tmp/' + str(Path(logical_socket).relative_to('/tmp')) if Path(logical_socket).is_relative_to('/tmp') else ('alias/server.sock' if mode == 'host-private' else None)
            cache_artifact = case / 'fs/run/criu.kdat.tmp' if mode == 'lab' else None
            need(cache_artifact is None or (not cache_artifact.exists() and not cache_artifact.is_symlink()), 'CRIU temporary-cache path already exists')
            files = filesystem_inventory(case / 'fs', skip_socket=skip)
            caches = [nano_cache(row['virtual_pid']) for row in graph['processes'] if row['role'] == 'nano']
            report = {'schema': 'semantic-target-native-checkpoint-v2', 'status': 'DUMPING_NATIVE_TARGET',
                      'source_case': str(case), 'mode': mode, 'root_pid': owner['root_pid'], 'application_count': len(pids),
                      'resource_graph': current, 'source_owner_sha256': cfg['owner_sha256'],
                      'source_processes': [{**stat_pid(pid), 'exe_sha256': sha(f'/proc/{pid}/exe'),
                                            'native_security': process_security(pid)} for pid in pids],
                      'mapped_files': mappings, 'filesystem_inventory': files, 'source_socket': logical_socket,
                      'nano_caches': caches, 'criu_binary_sha256': CRIU_SHA,
                      'source_architecture_state_in_semantic_archive': False}
            write_private(checkpoint / 'native-manifest.json', report)
            (checkpoint / 'images').mkdir(mode=0o700)
            command = [str(runtime / 'run-criu'), 'dump', '--no-default-config', '--tree', str(owner['root_pid']),
                       '--images-dir', str(checkpoint / 'images'), '--work-dir', str(checkpoint),
                       '--log-file', 'dump.log', '-v4', '--shell-job', '--cpu-cap=all',
                       '--manage-cgroups=ignore', '--freeze-cgroup', str(group), '--leave-running']
            with (checkpoint / 'dump-output.log').open('wb') as output:
                result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, timeout=180)
            if cache_artifact is not None:remove_new_criu_cache_artifact(cache_artifact)
            need(result.returncode == 0, 'Native CRIU dump failed; inspect private checkpoint log')
            need(filesystem_inventory(case / 'fs', skip_socket=skip) == files, 'Native target files changed during dump')
            copy_filesystem(case / 'fs', checkpoint / 'filesystem', files)
            need(file_profile(pids) == mappings, 'Native target backing mappings changed during dump')
            images = {path.name: {'bytes': path.stat().st_size, 'sha256': sha(path)}
                      for path in (checkpoint / 'images').iterdir() if path.is_file()}
            need(bool(images), 'Native dump produced no images')
            report.update(status='NATIVE_TARGET_DUMPED_LEAVE_RUNNING', image_manifest=images,
                          source_clock_after_dump=app_clocks(owner['root_pid']),
                          image_bytes=sum(value['bytes'] for value in images.values()))
            write_private(checkpoint / 'native-manifest.json', report)
    finally:
        for guard in guards:
            guard.close()
    return {'status': 'NATIVE_TARGET_DUMPED_LEAVE_RUNNING', 'checkpoint': str(checkpoint), 'applications': len(pids)}


def snapshot_owned(factory, destination, resource_graph, *, runtime_dir):
    mode = factory_mode(factory)
    need(factory.owner['phase'] == 'supervising', 'Seal and hand off the fresh constructor before native qualification')
    validate_ctty(resource_graph)
    destination = Path(destination)
    need(destination.is_absolute() and destination.resolve(strict=False) == destination and
         destination.parent.resolve(strict=True).is_relative_to(mode_scope(mode)),
         'Native checkpoint destination is outside the dedicated lab')
    need(not destination.is_relative_to(factory.case),
         'Native checkpoint must be outside the source case: restore shadows that path')
    destination.mkdir(mode=0o700)
    runtime = verify_criu(runtime_dir)
    lock = os.open(factory.case / 'native-checkpoint.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        write_private(destination / 'operation.json', {'owner_sha256': sha(factory.case / 'constructor-owner.json'),
            'resource_graph': resource_graph, 'criu_runtime': str(runtime), 'mode': mode})
        command = ['/usr/bin/python3', '-I', '-c',
                   'import sys;sys.path.insert(0,sys.argv[1]);from semantic.native.checkpoint import _snapshot_inner;'
                   'import json;print(json.dumps(_snapshot_inner(sys.argv[2],sys.argv[3])))',
                   str(code_root()), str(factory.case), str(destination)]
        try:
            result = factory.run(command, capture_output=True, text=True, timeout=220)
        except subprocess.CalledProcessError as error:
            with (destination / 'snapshot-worker-error.log').open('w') as stream:
                os.chmod(stream.fileno(), 0o600)
                stream.write(error.stdout or '');stream.write(error.stderr or '')
            raise OwnershipError('Native checkpoint worker failed; inspect private snapshot-worker-error.log') from error
        factory.assert_owned()
        return json.loads(result.stdout)
    finally:
        os.close(lock)


def verify_checkpoint(checkpoint):
    checkpoint = Path(checkpoint).resolve(strict=True)
    manifest = read(checkpoint / 'native-manifest.json')
    need(checkpoint.is_relative_to(mode_scope(manifest['mode'])), 'Native checkpoint is outside owned scope')
    need(manifest['schema'] == 'semantic-target-native-checkpoint-v2' and
         manifest['status'] == 'NATIVE_TARGET_DUMPED_LEAVE_RUNNING', 'Native checkpoint is incomplete')
    need(not checkpoint.is_relative_to(Path(manifest['source_case'])),
         'Native checkpoint is hidden by its source-case restore shadow')
    validate_ctty(manifest['resource_graph'])
    need(len(manifest['source_processes']) == manifest['application_count'], 'Native checkpoint process count differs')
    need({p.name for p in (checkpoint / 'images').iterdir()} == set(manifest['image_manifest']), 'Native image membership differs')
    for name, entry in manifest['image_manifest'].items():
        need(Path(name).name == name, 'Unsafe native image name')
        path = checkpoint / 'images' / name
        need(path.is_file() and not path.is_symlink() and path.stat().st_size == entry['bytes'] and
             sha(path) == entry['sha256'], 'Native checkpoint image changed')
    need(filesystem_inventory(checkpoint / 'filesystem') == manifest['filesystem_inventory'], 'Native checkpoint files changed')
    for entry in manifest['mapped_files']['files'].values():
        path = Path(entry['path'])
        need(path.is_absolute() and (path.is_relative_to('/usr') or path == Path('/etc/ld.so.cache')) and
             sha(path) == entry['sha256'] and stat.S_IMODE(path.stat().st_mode) == entry['mode'],
             'Native target requires matching installed mapped files')
    return manifest


SUPERVISOR = '''import hashlib,json,os,sys
from pathlib import Path
case=Path(sys.argv[1]);config=case/'restore-config.json'
assert hashlib.sha256(config.read_bytes()).hexdigest()==sys.argv[2]
cfg=json.loads(config.read_text());sys.path.insert(0,cfg['module_root'])
from semantic.native.checkpoint import _restore_supervisor
_restore_supervisor(case)
'''
HOOK = '''#!/usr/bin/python3 -I
import hashlib,json,os,sys
from pathlib import Path
case=Path(os.environ['SEMANTIC_NATIVE_RESTORE_CASE']);p=case/'restore-config.json'
assert hashlib.sha256(p.read_bytes()).hexdigest()==os.environ['SEMANTIC_NATIVE_RESTORE_CONFIG_SHA256']
cfg=json.loads(p.read_text());sys.path.insert(0,cfg['module_root'])
from semantic.native.checkpoint import _restore_hook
_restore_hook(case)
'''


def _restore_hook(case):
    if os.environ.get('CRTOOLS_SCRIPT_ACTION') != 'pre-resume':
        return
    case = Path(case)
    cfg = read(case / 'restore-config.json')
    need(os.fsencode(case) in Path('/proc/1/cmdline').read_bytes().split(b'\0') and
         (case / 'NATIVE_RESTORE_OWNER').read_text() == RESTORE_MARKER, 'Restore hook is outside its own namespace')
    group = Path(cfg['app_cgroup'])
    need(not (group / 'cgroup.procs').read_text().strip(), 'Restore app cgroup already populated')
    rows = cfg['manifest']['source_processes']
    for row in rows:
        pid = row['pid']
        need(sha(f'/proc/{pid}/exe') == row['exe_sha256'] and
             namespaces(pid)['pid'] == namespaces(1)['pid'] and namespaces(pid)['mnt'] == namespaces(1)['mnt'],
             'Restored application role/namespace differs')
        (group / 'cgroup.procs').write_text(str(pid))
    need(os.getpid() not in {int(value) for value in (group / 'cgroup.procs').read_text().split()},
         'CRIU hook joined the application freezer')
    (group / 'cgroup.freeze').write_text('1')
    write_private(case / 'pre-resume-hook.json', {'status': 'APPS_ONLY_FREEZE_REQUESTED', 'pids': sorted(row['pid'] for row in rows)})


def mount_without_mtab(arguments):
    """Namespace mounts must not create /run/mount in the copied app tree."""
    need(arguments and arguments[0] == '/usr/bin/mount', 'Expected a controlled mount command')
    return subprocess.run([arguments[0], '--no-mtab', *arguments[1:]],
                          check=True, capture_output=True, timeout=30)


def _restore_supervisor(case):
    need(os.getpid() == 1 and os.getuid() == 0, 'Native restore requires its own privileged PID1')
    case = Path(case)
    cfg = read(case / 'restore-config.json')
    mode = cfg['manifest']['mode']
    need(case.parent == (BASE if mode == 'lab' else owned_host_root() / 'instances') and
         (case / 'NATIVE_RESTORE_OWNER').read_text() == RESTORE_MARKER,
         'Native restore supervisor marker differs')
    os.umask(0o077)
    outer = int(next(row for row in Path('/proc/self/status').read_text().splitlines() if row.startswith('NSpid:')).split()[1])
    need(outer > 1, 'Native restore supervisor has no outer namespace identity')
    os.setsid()
    report = {'status': 'INITIALIZING_NATIVE_RESTORE', 'outer_init_pid': outer, 'case': str(case)}
    command = mount_without_mtab
    try:
        command(['/usr/bin/mount', '--make-rprivate', '/'])
        command(['/usr/bin/mount', '-t', 'proc', '-o', 'nosuid,nodev,noexec', 'proc', '/proc'])
        # Shadow only the exact source case in this new mount namespace.
        command(['/usr/bin/mount', '--bind', str(case / 'shadow'), cfg['manifest']['source_case']])
        for name in (['root', 'home', 'tmp', 'run', 'var'] if mode == 'lab' else ['root', 'home', 'tmp']):
            command(['/usr/bin/mount', '--bind', str(case / 'fs' / name), '/' + name])
        if mode == 'host-private':
            socket_dir = Path(cfg['manifest']['source_socket']).parent
            if not socket_dir.is_relative_to('/tmp'):
                need(socket_dir.parent == Path('/work/cases/integration') and socket_dir.name.startswith('case-'),
                     'Host restore socket alias is outside its admitted profile')
                command(['/usr/bin/mount', '--bind', str(case / 'fs/alias'), str(socket_dir)])
            command(['/usr/bin/mount', '-t', 'devpts', '-o', 'newinstance,gid=5,mode=620,ptmxmode=666,nosuid,noexec', 'devpts', '/dev/pts'])
            if identity('/dev/ptmx') != identity('/dev/pts/ptmx'):
                command(['/usr/bin/mount', '--bind', '/dev/pts/ptmx', '/dev/ptmx'])
            cgroup = Path('/proc/self/cgroup').read_text().strip()
            need(cgroup == '0::/system.slice/' + cfg['service_unit'], 'Restore controller is outside its owned service')
        else:
            command(['/usr/bin/mount', '-t', 'tmpfs', '-o', 'mode=755,size=16m,nosuid', 'tmpfs', '/dev'])
            for name, major, minor in [('null', 1, 3), ('zero', 1, 5), ('random', 1, 8), ('urandom', 1, 9), ('tty', 5, 0)]:
                path = Path('/dev') / name
                os.mknod(path, stat.S_IFCHR | 0o666, os.makedev(major, minor));path.chmod(0o666)
            Path('/dev/pts').mkdir()
            command(['/usr/bin/mount', '-t', 'devpts', '-o', 'newinstance,gid=5,mode=620,ptmxmode=666,nosuid,noexec', 'devpts', '/dev/pts'])
            Path('/dev/ptmx').symlink_to('pts/ptmx');Path('/dev/fd').symlink_to('/proc/self/fd')
            Path('/dev/shm').mkdir(mode=0o1777)
            command(['/usr/bin/mount', '-t', 'tmpfs', '-o', 'mode=1777,size=16m,nosuid,nodev', 'tmpfs', '/dev/shm'])
            # Only private loopback is enabled. The profile excludes network sockets.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as net:
                request = struct.pack('16sh', b'lo', 0)
                flags = struct.unpack('16sh', fcntl.ioctl(net.fileno(), 0x8913, request)[:18])[1]
                fcntl.ioctl(net.fileno(), 0x8914, struct.pack('16sh', b'lo', flags | 1))
            Path('/dev/net').mkdir()
            os.mknod('/dev/net/tun', stat.S_IFCHR | 0o600, os.makedev(10, 200))
        group = Path(cfg['app_cgroup']);group.mkdir()
        reserve = max(row['pid'] for row in cfg['manifest']['source_processes']) + 1024
        Path('/proc/sys/kernel/ns_last_pid').write_text(str(reserve))
        runtime = verify_criu(cfg['criu_runtime'])
        command_args = [str(runtime / 'run-criu'), 'restore', '--no-default-config', '--images-dir', cfg['images'],
                        '--work-dir', str(case), '--log-file', 'restore.log', '-v4', '--shell-job',
                        '--cpu-cap=all', '--manage-cgroups=ignore', '--restore-detached', '--early-ctty',
                        '--pidfile', str(case / 'restored.pid'), '--action-script', str(case / 'restore-hook')]
        env = dict(os.environ, SEMANTIC_NATIVE_RESTORE_CASE=str(case),
                   SEMANTIC_NATIVE_RESTORE_CONFIG_SHA256=sha(case / 'restore-config.json'))
        restore_started = time.monotonic_ns()
        with (case / 'restore-output.log').open('wb') as output:
            completed = subprocess.run(command_args, stdin=subprocess.DEVNULL, stdout=output,
                                       stderr=subprocess.STDOUT, env=env, timeout=180)
        report['criu_returncode'] = completed.returncode
        need(completed.returncode == 0, 'Independent native CRIU restore failed')
        freeze(group, 1)
        expected = {row['pid'] for row in cfg['manifest']['source_processes']}
        need({int(value) for value in (group / 'cgroup.procs').read_text().split()} == expected,
             'Restored application cgroup membership differs')
        root_pid = cfg['manifest']['root_pid']
        need(int((case / 'restored.pid').read_text()) == root_pid, 'Restored native root PID differs')
        for row in cfg['manifest']['source_processes']:
            current = stat_pid(row['pid'])
            need(all(current[key] == row[key] for key in ['pid', 'ppid', 'pgid', 'sid', 'tty_nr', 'tpgid']),
                 'Restored native kernel process/TTY graph differs')
            need(process_security(row['pid']) == row['native_security'],
                 'Restored native process security context differs')
        if mode == 'lab':remove_new_criu_cache_artifact(case / 'fs/run/criu.kdat.tmp')
        logical_socket = Path(cfg['manifest']['source_socket'])
        skip = 'tmp/' + str(logical_socket.relative_to('/tmp')) if logical_socket.is_relative_to('/tmp') else ('alias/server.sock' if mode == 'host-private' else None)
        need(filesystem_inventory(case / 'fs', skip_socket=skip) == cfg['manifest']['filesystem_inventory'],
             'Restored native filesystem metadata/security labels differ')
        rebindings = [rebind_nano(item) for item in cfg['manifest']['nano_caches']]
        current_clocks = app_clocks(root_pid)
        elapsed = time.monotonic_ns() - restore_started
        for name, value in current_clocks.items():
            need(cfg['manifest']['resource_graph']['clocks'][name] <= value <=
                 cfg['manifest']['source_clock_after_dump'][name] + elapsed + 1_000_000_000,
                 'Restored native clock is outside its recorded checkpoint interval')
        report.update(status='NATIVE_RESTORE_READY_FROZEN', application_count=len(expected),
                      inner_namespaces=namespaces(1), app_time_namespace=namespaces(root_pid)['time'],
                      supervisor_exe_sha256=sha('/proc/1/exe'), app_cgroup_identity=identity(group),
                      nano_cache_rebindings=rebindings, native_checkpoint_registers_restored=True,
                      restored_app_clocks=current_clocks, restored_clock_interval_verified=True,
                      native_file_security_labels_verified=True, native_process_security_contexts_verified=True,
                      original_semantic_source_registers_restored=False)
        write_private(case / 'clock-proof.json', {'app_cgroup': str(group), 'app_time_namespace': report['app_time_namespace']})
        write_private(case / 'restore-report.json', report)
        write_private(case / 'ready.json', report)
        def reap(*unused):
            while True:
                try:
                    pid, _ = os.waitpid(-1, os.WNOHANG)
                    if not pid:return
                except ChildProcessError:return
        signal.signal(signal.SIGCHLD, reap);reap()
        while True:signal.pause()
    except BaseException as error:
        report.update(status='NATIVE_RESTORE_FAILED', error_type=type(error).__name__, error=str(error))
        write_private(case / 'restore-report.json', report)
        raise


class RestoredCase:
    def __init__(self, case):
        self.case = Path(case).resolve(strict=True)
        need((self.case / 'NATIVE_RESTORE_OWNER').read_text() == RESTORE_MARKER, 'Native restored case marker differs')
        self.owner = read(self.case / 'restored-owner.json')
        mode = self.owner['mode']
        need(self.case.parent == (BASE if mode == 'lab' else mode_scope(mode) / 'instances'),
             'Restored case is outside its owned prefix')
        self.assert_owned()

    def assert_owned(self):
        owner = self.owner
        need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == owner['boot_id'], 'Restored owner belongs to another boot')
        need(namespaces('self') == owner['caller_namespaces'] and identity('/') == owner['caller_root'], 'Restored owner caller view changed')
        pid = owner['init_pid']
        need(stat_pid(pid)['start_ticks'] == owner['init_start_ticks'] and namespaces(pid) == owner['inner_namespaces'],
             'Restored PID1 identity changed')
        need(owner['inner_namespaces']['pid'] != owner['caller_namespaces']['pid'] and
             owner['inner_namespaces']['mnt'] != owner['caller_namespaces']['mnt'],
             'Restored PID/mount namespaces are not private')
        need(sha(f'/proc/{pid}/exe') == owner['supervisor_exe_sha256'] and
             sha(self.case / 'restore-supervisor.py') == owner['supervisor_sha256'] and
             owner['supervisor_sha256'] == hashlib.sha256(SUPERVISOR.encode()).hexdigest() and
             os.fsencode(self.case) in Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0'),
             'Restored supervisor changed')
        need(identity(owner['app_cgroup']) == owner['app_cgroup_identity'], 'Restored cgroup changed')
        root = owner['root_outer_pid']
        need(stat_pid(root)['start_ticks'] == owner['root_outer_start_ticks'] and
             namespaces(root)['pid'] == owner['inner_namespaces']['pid'] and
             namespaces(root)['time'] == owner['app_time_namespace'], 'Restored application root identity changed')

    def run(self, arguments, **kwargs):
        self.assert_owned()
        command = ['/usr/bin/nsenter', '--target', str(self.owner['init_pid']), '--mount', '--uts', '--ipc', '--net',
                   '--time=/proc/' + str(self.owner['root_outer_pid']) + '/ns/time', '--pid', '--root', '--wd',
                   '--', *map(str, arguments)]
        return subprocess.run(command, check=True, **kwargs)

    def thaw(self):
        self.assert_owned();freeze(self.owner['app_cgroup'], 0)

    def stop(self):
        self.assert_owned()
        if self.owner.get('mode') == 'host-private':
            need(self.owner['service_unit'] == 'arch-m2m-semantic-' + self.case.name + '.service', 'Restore service identity differs')
            subprocess.run(['/usr/bin/systemctl', 'stop', self.owner['service_unit']], check=True, timeout=20)
            return
        descriptor = os.pidfd_open(self.owner['init_pid'])
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            need(bool(select.select([descriptor], [], [], 10)[0]), 'Owned restore PID1 did not exit')
        finally:os.close(descriptor)
        group = Path(self.owner['app_cgroup'])
        deadline = time.monotonic() + 10
        while (group / 'cgroup.procs').read_text().strip():
            need(identity(group) == self.owner['app_cgroup_identity'] and time.monotonic() < deadline,
                 'Owned restore cgroup did not empty')
            time.sleep(.02)
        need(identity(group) == self.owner['app_cgroup_identity'], 'Owned restore cgroup changed during cleanup')
        group.rmdir()


def restore_owned(checkpoint, *, runtime_dir, readback_assets=()):
    checkpoint = Path(checkpoint).resolve(strict=True)
    manifest = verify_checkpoint(checkpoint)
    runtime = verify_criu(runtime_dir)
    mode = manifest['mode']
    parent = BASE if mode == 'lab' else owned_host_root() / 'instances'
    case = Path(tempfile.mkdtemp(prefix='native-restore-', dir=parent));case.chmod(0o700)
    (case / 'NATIVE_RESTORE_OWNER').write_text(RESTORE_MARKER);(case / 'NATIVE_RESTORE_OWNER').chmod(0o600)
    copy_filesystem(checkpoint / 'filesystem', case / 'fs', manifest['filesystem_inventory'])
    (case / 'shadow').mkdir(mode=0o700)
    # Case-local socket paths outside /tmp are recreated in this shadow.
    source = Path(manifest['source_case'])
    need(source.parent == parent and source != case and source.is_dir(), 'Native source case alias is outside owned prefix')
    for name in readback_assets:
        need(Path(name).name == name and (source / name).is_file() and not (source / name).is_symlink(), 'Unsafe readback support asset')
        shutil.copyfile(source / name, case / name)
        (case / name).chmod(0o600)
        need(encoded_native_xattrs(source / name) == encoded_native_xattrs(case / name),
             'Readback receipt inherited another native security label')
    (case / 'restore-supervisor.py').write_text(SUPERVISOR);(case / 'restore-supervisor.py').chmod(0o600)
    (case / 'restore-hook').write_text(HOOK);(case / 'restore-hook').chmod(0o700)
    cfg = {'schema': 'semantic-native-restore-v2', 'manifest': manifest, 'checkpoint': str(checkpoint),
           'images': str(checkpoint / 'images'), 'criu_runtime': str(runtime), 'module_root': str(code_root()),
           'app_cgroup': str(application_group(case, mode))}
    if mode == 'host-private':cfg['service_unit'] = 'arch-m2m-semantic-' + case.name + '.service'
    write_private(case / 'restore-config.json', cfg)
    command = ['/usr/bin/unshare', '--mount', '--pid', '--fork', '--kill-child=SIGKILL']
    if mode == 'lab':command += ['--uts', '--ipc', '--net']
    command += ['/usr/bin/python3', '-I', str(case / 'restore-supervisor.py'), str(case),
                sha(case / 'restore-config.json')]
    wrapper = None
    if mode == 'host-private':
        need(os.readlink('/proc/1/exe') == '/usr/lib/systemd/systemd', 'Host restore must start from initial systemd namespace')
        subprocess.run(['/usr/bin/systemd-run', '--unit=' + cfg['service_unit'].removesuffix('.service'), '--collect',
                        '--service-type=exec', '--property=Delegate=yes', '--property=KillMode=control-group',
                        '--property=TimeoutStopSec=5s', '--property=MemoryMax=1G', '--property=CPUQuota=100%',
                        '--property=StandardOutput=append:' + str(case / 'supervisor-output.log'),
                        '--property=StandardError=inherit', *command], check=True, capture_output=True)
    else:
        with (case / 'supervisor-output.log').open('wb') as output:
            wrapper = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                       start_new_session=True)
    wrapper_pidfd = os.pidfd_open(wrapper.pid) if wrapper is not None else None
    try:
        deadline = time.monotonic() + 220
        while not (case / 'ready.json').is_file():
            if wrapper is not None:
                need(wrapper.poll() is None, 'Native restore supervisor exited: ' + str(case))
            else:
                status = subprocess.check_output(['/usr/bin/systemctl', 'show', cfg['service_unit'], '-p', 'ActiveState', '--value'], text=True).strip()
                need(status in ['active', 'activating'], 'Native restore service exited: ' + str(case))
            need(time.monotonic() < deadline, 'Native restore supervisor timed out')
            time.sleep(.05)
        ready = read(case / 'ready.json');init = ready['outer_init_pid']
        need(ready['status'] == 'NATIVE_RESTORE_READY_FROZEN', 'Native restore readiness differs')
        root_pid = manifest['root_pid'];root_outer = []
        for entry in Path('/proc').iterdir():
            if entry.name.isdecimal():
                try:
                    if namespaces(entry.name)['pid'] == ready['inner_namespaces']['pid']:
                        fields = next(row for row in (entry / 'status').read_text().splitlines() if row.startswith('NSpid:')).split()
                        if int(fields[-1]) == root_pid:root_outer.append(int(entry.name))
                except (OSError, ValueError):pass
        need(len(root_outer) == 1, 'Restored root host identity is ambiguous')
        owner = {'schema': 'semantic-native-restored-v2', 'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                 'caller_namespaces': namespaces('self'), 'caller_root': identity('/'), 'init_pid': init,
                 'init_start_ticks': stat_pid(init)['start_ticks'], 'inner_namespaces': namespaces(init),
                 'root_pid': root_pid, 'root_outer_pid': root_outer[0], 'root_outer_start_ticks': stat_pid(root_outer[0])['start_ticks'],
                 'socket': manifest['source_socket'], 'desired_pids': sorted(row['pid'] for row in manifest['source_processes']),
                 'supervisor_exe_sha256': ready['supervisor_exe_sha256'], 'supervisor_sha256': sha(case / 'restore-supervisor.py'),
                 'app_cgroup': cfg['app_cgroup'], 'app_cgroup_identity': ready['app_cgroup_identity'],
                 'app_time_namespace': ready['app_time_namespace'], 'native_checkpoint': str(checkpoint), 'mode': mode}
        if mode == 'host-private':owner['service_unit'] = cfg['service_unit']
        write_private(case / 'restored-owner.json', owner)
        return RestoredCase(case)
    except BaseException:
        if wrapper_pidfd is None:
            subprocess.run(['/usr/bin/systemctl', 'stop', cfg['service_unit']], check=True, timeout=20)
        elif not select.select([wrapper_pidfd], [], [], 0)[0]:
            signal.pidfd_send_signal(wrapper_pidfd, signal.SIGKILL)
            wrapper.wait(timeout=10)
        raise
    finally:
        if wrapper_pidfd is not None:os.close(wrapper_pidfd)


def qualify_roundtrip(factory, checkpoint, resource_graph, *, runtime_dir, verifier, readback_assets=()):
    """The verifier must independently compare the restored data/resources."""
    need(callable(verifier), 'Independent native restore verifier is required')
    snapshot_owned(factory, checkpoint, resource_graph, runtime_dir=runtime_dir)
    restored = restore_owned(checkpoint, runtime_dir=runtime_dir, readback_assets=readback_assets)
    try:
        restored.thaw()
        proof = verifier(restored)
        need(isinstance(proof, dict) and proof.get('status') == 'SEMANTIC_AND_RESOURCES_VERIFIED' and
             proof.get('independent_readback') is True, 'Native restore semantic/resource verification failed')
        result = {'schema': 'semantic-native-checkpoint-qualification-v2',
                  'status': 'NATIVE_CHECKPOINT_ROUNDTRIP_VERIFIED', 'checkpoint': str(checkpoint),
                  'manifest_sha256': sha(Path(checkpoint) / 'native-manifest.json'), 'restored_case': str(restored.case),
                  'restored': True,
                  'source_case': str(factory.case), 'source_left_running': True,
                  'independent_verifier': proof, 'source_images_in_semantic_bundle': False}
        write_private(Path(checkpoint) / 'qualification.json', result)
        return result, restored
    except BaseException:
        restored.stop()
        raise
