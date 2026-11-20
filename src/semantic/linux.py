"""Actual Linux namespace provider for owned semantic constructor instances.

Source capture executes inside the independently pinned source namespace. The
outer restore transaction owns only a newly constructed target and its proof
clone. No legacy runtime is adopted without startup provenance.
"""
import argparse
import fcntl
import hashlib
import itertools
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import stat as stat_module
import subprocess
import tempfile
import sys
import time
import uuid

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from semantic import backend, registry, resources
from semantic.archive import ArchiveWriter, ArchiveReader
from semantic.codec import blob, unblob, dumps, require
from semantic.errors import UnsupportedState, OwnershipError
from semantic.memory import ProcMemory
from semantic.ownership import ProcessGuard, CaptureFreeze
from semantic.publication import publish_bundle
from semantic.native.factory import Factory, build_helper, stat_pid, write_private
from semantic.adapters import bash, nano, tmux
from semantic.adapters.nano.boundary import certify as certify_nano

HOST_ROOT = Path('/srv/arch-m2m/semantic')
LAB_ROOT = Path('/work/semantic/native')
STATE_MARKER = 'arch-m2m-semantic-state-v1\n'
ROLE_SHA = {role: digest for role, digest in resources.ROLES.values()}
HELPER_SOURCES = ['native/pid_factory.c', 'native/trace_injection.h',
                  'adapters/bash/heap_loader.c', 'adapters/tmux/grid_native.c']
HELPER_BINARIES = ['pid-factory', 'bash_heap.so', 'grid_native.so']


def read(path):
    return json.loads(Path(path).read_text())


def sha(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream, 'sha256').hexdigest()


def private_json(path, value):
    write_private(Path(path), value)


def verify_helpers(directory):
    """Prebuilt generic software is distinct from serialized process state."""
    directory = Path(directory).absolute()
    require(directory.resolve(strict=True) == directory and directory.is_dir()
            and directory.stat().st_uid == 0 and stat_module.S_IMODE(directory.stat().st_mode) == 0o700,
            'Generic helper directory must be canonical, root-owned and private')
    manifest = read(directory / 'helper-manifest.json')
    require(set(manifest) == {'schema', 'architecture', 'compile_flags', 'sources', 'binaries'}
            and manifest['schema'] == 1 and manifest['architecture'] == 'x86_64'
            and manifest['compile_flags'] == ['-march=x86-64', '-mtune=generic']
            and set(manifest['sources']) == set(HELPER_SOURCES) and set(manifest['binaries']) == set(HELPER_BINARIES),
            'Generic helper manifest profile differs')
    for name in HELPER_SOURCES:
        require(manifest['sources'][name] == sha(Path(__file__).parent / name), 'Generic helper source revision differs')
    for name in HELPER_BINARIES:
        path = directory / name;row = manifest['binaries'][name];info = path.lstat()
        require(stat_module.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                and set(row) == {'sha256', 'bytes'} and info.st_size == row['bytes'] and sha(path) == row['sha256'],
                'Generic helper executable integrity differs')
    return directory


def app_group(case):
    group = Path(read(case / 'clock-proof.json')['app_cgroup'])
    require(group.is_absolute() and group.is_relative_to('/sys/fs/cgroup') and '..' not in group.parts,
            'Invalid owned application cgroup path')
    return group


def inside_case(case):
    case = Path(case).absolute()
    require(case.resolve(strict=True) == case, 'Noncanonical owned case')
    restored = (case / 'NATIVE_RESTORE_OWNER').is_file()
    if restored:
        require((case / 'NATIVE_RESTORE_OWNER').read_text() == 'semantic-native-checkpoint-restore-v1\n',
                'Native restored case marker differs')
        owner = read(case / 'restored-owner.json')
        owner = {**owner, 'phase': 'supervising', 'restored': True}
    else:
        require((case / 'CONSTRUCTOR_OWNER').read_text() == 'semantic-native-constructor-v1\n',
                'Not an owned semantic constructor instance')
        owner = read(case / 'constructor-owner.json')
    require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == owner['boot_id'], 'Instance belongs to another boot')
    for key in ['pid', 'mnt', 'time', 'net', 'uts', 'ipc']:
        expected = owner['app_time_namespace'] if restored and key == 'time' else owner['inner_namespaces'][key]
        require(os.readlink('/proc/self/ns/' + key) == expected,
                'Worker is outside the owned constructor namespace')
    argv = Path('/proc/1/cmdline').read_bytes().split(b'\0')
    require(os.fsencode(case) in argv or os.fsencode(owner.get('supervisor_path', case / 'restore-supervisor.py')) in argv,
            'Namespace PID1 does not belong to this constructor')
    return case, owner


def syscall(pid):
    fields = Path(f'/proc/{pid}/syscall').read_text().split()
    return int(fields[0]) if fields and fields[0].lstrip('-').isdigit() else None


def wait_for(test, message, timeout=15):
    deadline = time.monotonic() + timeout
    while not test():
        require(time.monotonic() < deadline, message)
        time.sleep(.025)


def freeze(group, value):
    identity = ProcessGuard._identity(group)
    (group / 'cgroup.freeze').write_text(str(value))
    wait_for(lambda: ProcessGuard._identity(group) == identity and
             'frozen ' + str(value) in (group / 'cgroup.events').read_text(), 'Owned freezer did not settle')


def executable_bias(pid):
    expected = os.stat(f'/proc/{pid}/exe');matches = []
    for line in Path(f'/proc/{pid}/maps').read_text().splitlines():
        row = line.split()
        device = tuple(int(value, 16) for value in row[3].split(':'))
        if row[2] == '00000000' and int(row[4]) == expected.st_ino and device == (os.major(expected.st_dev), os.minor(expected.st_dev)):
            matches.append(int(row[0].split('-')[0], 16))
    require(len(matches) == 1, 'Executable mapping is ambiguous')
    return matches[0]


def attach_nano_boundary(guard):
    def boundary(name):
        require(name == 'nano-main-input' and guard.registers is not None, 'Nano boundary certificate is absent')
        with ProcMemory(guard.pid, guard) as memory:
            return certify_nano(memory, executable_bias(guard.pid), guard.registers)
    guard.boundary = boundary


def startup_receipts(case, owner, pids):
    result = {}
    receipt = case / 'semantic-instance.json'
    if receipt.is_file():
        data = read(receipt)
        require(data.get('schema') == 1 and data.get('backend') == backend.BACKEND,
                'Semantic instance startup receipt differs')
        require(isinstance(data.get('nano_startup'), dict), 'Missing Nano startup receipt table')
        result.update(data['nano_startup'])
    # Public synthetic fixture provenance is explicit. No existing v1 owner,
    # guessed default quote regex or current on-disk nanorc is accepted here.
    fixture = case / 'probe.json'
    if fixture.is_file():
        data = read(fixture)
        require(data.get('schema') == 1 and data.get('purpose') == 'synthetic-semantic-four-process'
                and set(data['pids'].values()) == set(pids), 'Unrecognized source fixture provenance')
        pid = data['pids']['nano'];argv = [unblob(value) for value in data['nano_argv']]
        require(argv == [b'/usr/bin/nano', b'-I', b'-w', b'--quotestr=x', b'document.txt'],
                'Synthetic Nano startup was not the qualified constructor')
        result['process:' + str(pid)] = {'argv': data['nano_argv'],
            'configuration': {'mode': 'ignore', 'files': [], 'startup_verified': True, 'quote_pattern': blob(b'x')},
            'locale': 'C.UTF-8'}
    for pid in pids:
        identifier = 'process:' + str(pid)
        if os.readlink(f'/proc/{pid}/exe') == '/usr/bin/nano' and identifier not in result:
            require(sha(f'/proc/{pid}/exe') == ROLE_SHA['nano'], 'Nano startup derivation requires the exact executable')
            argv = Path(f'/proc/{pid}/cmdline').read_bytes().rstrip(b'\0').split(b'\0')
            environment = Path(f'/proc/{pid}/environ').read_bytes().rstrip(b'\0').split(b'\0')
            result[identifier] = derive_nano_receipt(argv, environment)
    return result


def derive_nano_receipt(argv, environment):
    """Only startup facts explicitly present in the pinned process argv/env."""
    require(isinstance(argv, list) and len(argv) >= 4 and argv[0] in [b'nano', b'/usr/bin/nano'],
            'Nano startup provenance requires explicit -I/--ignorercfiles or an enrolled configuration receipt')
    # A narrow unambiguous getopt spelling: all admitted flags precede one
    # filename. This also avoids POSIXLY_CORRECT and arguments after -- being
    # mistaken for startup switches. Other spellings need an explicit receipt.
    options = argv[1:-1]
    separator = options[-1] == b'--'
    if separator:options = options[:-1]
    require(argv[-1] and (separator or not argv[-1].startswith(b'-'))
            and all(value in [b'-I', b'--ignorercfiles', b'-w', b'--nowrap']
                    or value.startswith(b'--quotestr=') for value in options)
            and (b'-I' in options or b'--ignorercfiles' in options),
            'Nano automatic startup receipt admits explicit ignore/quote/nowrap flags before one filename only')
    quote = [value[len(b'--quotestr='):] for value in options if value.startswith(b'--quotestr=')]
    require(len(quote) == 1 and quote[0] and not any(value == b'--quotestr' or value.startswith(b'-Q') for value in options),
            'Nano startup requires one explicit --quotestr=PATTERN; no default regex is guessed')
    env = {}
    for value in environment:
        require(isinstance(value, bytes) and b'=' in value, 'Malformed Nano startup environment')
        name, content = value.split(b'=', 1)
        require(name not in env, 'Ambiguous duplicate Nano startup environment')
        env[name] = content
    locale = env.get(b'LC_ALL') or env.get(b'LC_CTYPE') or env.get(b'LANG') or b'C'
    require(locale in [b'C', b'C.UTF-8', b'C.utf8', b'en_US.UTF-8'], 'Nano startup locale is outside its native profile')
    return {'argv': [blob(value) for value in argv],
            'configuration': {'mode': 'ignore', 'files': [], 'startup_verified': True, 'quote_pattern': blob(quote[0])},
            'locale': locale.decode('ascii')}


def nano_context(case, node, guard, receipt):
    actual_argv = Path(f'/proc/{guard.pid}/cmdline').read_bytes().rstrip(b'\0').split(b'\0')
    require(actual_argv == [unblob(value) for value in receipt['argv']], 'Nano startup argv differs from its trusted receipt')
    with ProcMemory(guard.pid, guard) as memory:
        dependencies = nano.required_files(memory, executable_bias(guard.pid), guard)
    require(len(dependencies) == 1 and dependencies[0]['role'] == 'active_buffer' and dependencies[0]['supported'],
            'Nano has an unrepresented persistent dependency')
    filename = unblob(dependencies[0]['path']);cwd = unblob(node['cwd'])
    path = posixpath.normpath(filename if filename.startswith(b'/') else posixpath.join(cwd, filename))
    return {'configuration': receipt['configuration'], 'locale': receipt['locale'], 'speed_encoding': 'numeric_baud',
            'backing_file': resources.file_fingerprint(os.fsdecode(path), filename=filename)}


class Capture:
    def __init__(self, case):
        self.case, self.owner = inside_case(case)
        self.guards = {};self.freeze_guard = None;self.cache = None

    def __enter__(self):
        require(self.owner['phase'] == 'supervising', 'Seal and hand off the source constructor before capture')
        group = app_group(self.case)
        pids = {int(value) for value in (group / 'cgroup.procs').read_text().split()}
        require(self.owner['root_pid'] in pids and 2 <= len(pids) <= 256, 'Source application membership differs')
        try:
            for pid in pids:
                executable = os.readlink(f'/proc/{pid}/exe')
                require(executable in resources.ROLES, 'Unsupported source executable in owned group')
                guard = ProcessGuard(pid, expected_exe_sha256=resources.ROLES[executable][1], group=group)
                self.guards[pid] = guard
                if executable == '/usr/bin/nano':attach_nano_boundary(guard)
            nanos = [guard for guard in self.guards.values() if guard.exe_sha256 == ROLE_SHA['nano']]
            self.receipts = startup_receipts(self.case, self.owner, pids) if nanos else {}
            self.freeze_guard = CaptureFreeze(group, list(self.guards.values()), nanos)
            self.freeze_guard.__enter__()
            self.graph = resources.capture_graph(self.owner['root_pid'], self.guards)
            self.cache = self.case / ('capture-cache-' + uuid.uuid4().hex)
            self.cache.mkdir(mode=0o700)
            self.cached = {};self.nano_contexts = {};files = {}
            for node in self.graph['processes']:
                pid = node['virtual_pid']
                if node['role'] == 'bash':
                    children = [row for row in self.graph['processes'] if row['parent'] == node['id']]
                    state = bash.export_live(pid, self.guards[pid], logical_id=node['id'], context={
                        'source_frozen': True, 'syscall': syscall(pid),
                        'mode': 'foreground-child' if children else 'prompt',
                        'children': [{'application': row['role'], 'pid': row['virtual_pid']} for row in children]})
                    path = self.cache / (str(pid) + '.json');private_json(path, state);self.cached[pid] = path
                    history_path = registry.bash_history_path(node, state)
                    if history_path and history_path != b'/dev/null':files[history_path] = self.capture_file(history_path)
                    del state
                elif node['role'] == 'nano':
                    require(node['id'] in self.receipts, 'Nano was not enrolled with startup provenance')
                    context = nano_context(self.case, node, self.guards[pid], self.receipts[node['id']])
                    self.nano_contexts[pid] = context
                    record = context['backing_file'];path = unblob(record['path'])
                    files[path] = {'kind': 'regular', **{key: record[key] for key in ['path', 'mode', 'uid', 'gid', 'mtime_ns', 'data']}}
                    for config in context['configuration']['files']:
                        logical = unblob(config['logical_path'])
                        file = self.capture_file(logical)
                        require(file['kind'] == 'regular' and file['data'] == config['data'], 'Nano startup configuration file changed')
                        files[logical] = file
            self.graph['files'] = list(files.values());resources.validate_graph(self.graph)
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    @staticmethod
    def capture_file(path):
        logical = Path(os.fsdecode(path))
        require(logical.is_absolute() and logical.resolve(strict=False) == logical and not logical.is_symlink(),
                'Source file dependency/absence has a symlink component')
        if not logical.exists():return {'path': blob(path), 'kind': 'absent'}
        row = resources.file_fingerprint(os.fsdecode(path))
        return {'kind': 'regular', **{key: row[key] for key in ['path', 'mode', 'uid', 'gid', 'mtime_ns', 'data']}}

    def resources(self):return self.graph

    def source_metadata(self):
        cpu = {}
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            if ':' in line:
                key, value = [part.strip() for part in line.split(':', 1)]
                cpu.setdefault(key, value)
        return {'architecture': os.uname().machine, 'kernel': os.uname().release,
                'cpu': {'vendor_id': cpu.get('vendor_id', 'unknown'), 'model_name': cpu.get('model name', 'unknown'),
                        'flags': sorted(set(cpu.get('flags', '').split()))}, 'capture_unix_ns': time.time_ns()}

    def export_application(self, node, writer):
        pid = node['virtual_pid'];guard = self.guards[pid]
        if node['role'] == 'bash':return read(self.cached[pid])
        if node['role'] == 'nano':return nano.export_live(guard, self.nano_contexts[pid])
        return tmux.export_owned(guard, writer)

    def assert_consistent(self):
        self.freeze_guard.assert_membership()
        for guard in self.guards.values():guard.assert_quiescent()
        current = resources.capture_graph(self.owner['root_pid'], self.guards)
        current['files'] = [self.capture_file(unblob(row['path'])) for row in self.graph['files']]
        result = resources.compare_graphs(self.graph, current)
        require(result['status'] == 'RESOURCES_VERIFIED', 'Source resources/files changed during capture')

    def __exit__(self, *args):
        try:
            if self.freeze_guard is not None:self.freeze_guard.__exit__(*args)
        finally:
            for guard in self.guards.values():guard.close()
            if self.cache is not None and self.cache.is_dir():shutil.rmtree(self.cache)


class InnerSource:
    def __init__(self, case):self.case = case
    def capture(self):return Capture(self.case)


def run_worker(factory, action, **arguments):
    command = ['/usr/bin/python3', '-I', str(Path(__file__).resolve()), '_worker', action, '--case', str(factory.case)]
    for name, value in arguments.items():
        if value is not None:command += ['--' + name.replace('_', '-'), str(value)]
    try:
        result = factory.run(command, capture_output=True, text=True, timeout=900,
                             freeze_policy='export' if action == 'export' else None)
    except subprocess.CalledProcessError as error:
        path = factory.case / (action + '-worker-error.private.log')
        path.write_text((error.stdout or '') + (error.stderr or ''));path.chmod(0o600)
        raise UnsupportedState('Owned semantic worker failed in ' + action + '; inspect ' + str(path)) from error
    return json.loads(result.stdout)


def trusted_metadata(path):
    info = path.lstat()
    require(stat_module.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid == 0 and stat_module.S_IMODE(info.st_mode) == 0o600,
            'Public capture metadata must be a private root-owned file')
    return read(path)


def public_source_case(owner):
    require(os.geteuid() == 0 and owner.name == 'constructor-owner.json' and
            owner.resolve(strict=True) == owner, 'Expected canonical semantic constructor owner as root')
    case = owner.parent
    if case.parent == HOST_ROOT / 'instances':
        require(re.fullmatch(r'[a-z][a-z0-9_-]{0,31}', case.name), 'Invalid semantic host instance name')
        marker = HOST_ROOT / 'OWNER'
        info = marker.lstat()
        require(stat_module.S_ISREG(info.st_mode) and info.st_uid == 0 and
                stat_module.S_IMODE(info.st_mode) == 0o600 and marker.read_text() == STATE_MARKER,
                'Unowned semantic state root')
    else:
        require(case.parent == LAB_ROOT and re.fullmatch(r'case-[a-f0-9]{12}', case.name) and
                b'/work/tools/lab_init.py' in Path('/proc/1/cmdline').read_bytes().split(b'\0'),
                'Public capture requires a managed instance in the host or dedicated integration state root')
    for directory in [case, *case.parents]:
        info = directory.lstat()
        require(stat_module.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Public capture requires trusted state directory ancestry')
    require(stat_module.S_IMODE(case.stat().st_mode) == 0o700, 'Public capture needs a private case directory')
    return case


def published_source(owner):
    case = public_source_case(owner)
    recorded = trusted_metadata(owner)
    require(recorded.get('case') == str(case) and
            recorded.get('phase') == 'supervising', 'Public capture requires a supervising constructor')
    instance = trusted_metadata(case / 'semantic-instance.json')
    publication = trusted_metadata(case / 'semantic-activated.json')
    require(instance.get('schema') == 1 and instance.get('backend') == backend.BACKEND and
            publication.get('instance') == instance.get('name') and publication.get('owner') == str(owner) and
            publication.get('socket') == recorded['socket'], 'Instance publication does not match its owner')
    if case.parent == HOST_ROOT / 'instances':
        require(instance['name'] == case.name and recorded.get('service_unit') ==
                'arch-m2m-semantic-' + case.name + '.service', 'Published host service identity differs')
    if publication.get('status') == 'SEMANTIC_INSTANCE_ACTIVE':
        receipt = trusted_metadata(case / 'semantic-transaction.json')
        require(receipt.get('schema') == 1 and receipt.get('phase') == 'active' and
                'token' in receipt and receipt['token'] is None and receipt.get('worker_action') is None and
                receipt.get('name') == instance.get('name') and
                receipt.get('init_start_ticks') == recorded['init_start_ticks'] and
                receipt.get('inner_namespaces') == recorded['inner_namespaces'] and
                receipt.get('case') == str(case) and receipt.get('init_pid') == recorded['init_pid'] and
                receipt.get('boot_id') == recorded['boot_id'] and
                bool(re.fullmatch('[0-9a-f]{64}', instance.get('source_manifest_sha256', ''))) and
                receipt.get('manifest_sha256') == instance['source_manifest_sha256'] and
                publication.get('native_checkpoint') is not None,
                'Restored instance has no committed activation receipt')
    else:
        require(publication.get('status') == 'SEMANTIC_SOURCE_INSTANCE_READY' and
                instance.get('origin') == 'fresh-managed-source', 'Source instance has not been published')
    factory = Factory(case)
    require(factory.owner == recorded, 'Constructor owner changed while opening published source')
    return factory


def export_owned(owner_path, output):
    owner = Path(owner_path).absolute()
    case = public_source_case(owner)
    output = Path(output).absolute()
    require(output.resolve(strict=False) == output and not output.exists(), 'Output must be a new canonical directory')
    # Public capture never creates a lock or scratch files in an unpublished
    # target. Internal restore readbacks call run_worker directly.
    lock = open_runtime_lock(case, create=False)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise UnsupportedState('Detach the active semantic terminal client before exporting this instance') from error
        factory = published_source(owner)
        with tempfile.TemporaryDirectory(prefix='export-', dir=case) as scratch:
            staging = Path(scratch) / 'bundle'
            report = run_worker(factory, 'export', output=staging)
            # Release access to the live source while verifying/copying large archives.
            os.close(lock)
            lock = None
            backend.verify_bundle(staging)
            verification = publish_bundle(staging, output, backend.verify_bundle)
    finally:
        if lock is not None:
            os.close(lock)
    return {'status': 'SEMANTIC_BUNDLE_EXPORTED', 'path': str(output), 'verification': verification,
            'source_capture': report, 'production_legacy_runtime_modified': False}


def open_runtime_lock(case, *, create=True):
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(Path(case) / 'runtime.lock', flags | (os.O_CREAT if create else 0), 0o600)
    info = os.fstat(descriptor)
    if not (stat_module.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid() and stat_module.S_IMODE(info.st_mode) == 0o600):
        os.close(descriptor)
        raise OwnershipError('Semantic runtime lock is not an owned private regular file')
    return descriptor


def load_bundle(case, path):
    case, _ = inside_case(case)
    path = Path(path)
    require(path.is_relative_to(case) and path.resolve(strict=True) == path, 'Worker input bundle is outside its owned case')
    return backend.Bundle(path)


def fresh_guard(case, node):
    marker = case / 'fresh' / node['id'].replace(':', '_')
    require(marker.is_file() and not marker.is_symlink(), 'Target transaction did not create this fresh marker')
    guard = ProcessGuard(node['virtual_pid'], expected_exe_sha256=node['exe_sha256'], fresh_marker=marker,
                         publication_marker=case / 'semantic-activated.json')
    try:
        resources.seccomp_mode(resources.fields(guard.pid))
        guard.assert_owned()
        return guard
    except BaseException:
        guard.close()
        raise


def transaction_guard(case, owner, bundle, action, token):
    """A constructor owner alone never authorizes semantic mutation."""
    require(not owner.get('restored') and not (case / 'semantic-activated.json').exists(),
            'Semantic mutation requires an unpublished fresh constructor')
    receipt = read(case / 'semantic-transaction.json')
    require(receipt.get('schema') == 1 and receipt.get('phase') == 'hydrating'
            and receipt.get('case') == str(case) and receipt.get('boot_id') == owner['boot_id']
            and receipt.get('init_pid') == owner['init_pid']
            and receipt.get('init_start_ticks') == owner['init_start_ticks']
            and receipt.get('inner_namespaces') == owner['inner_namespaces']
            and receipt.get('manifest_sha256') == sha(bundle.reader.path / 'manifest.json')
            and isinstance(token, str) and len(token) == 64 and receipt.get('token') == token
            and receipt.get('worker_action') == action,
            'Fresh transaction authorization does not match this worker action')
    return receipt


def materialize(case, bundle):
    for node in bundle.resources['processes']:
        directory = Path(os.fsdecode(unblob(node['cwd'])))
        require(directory.resolve(strict=False) == directory, 'Target cwd has a symlink')
        if not directory.is_dir():
            require(directory.is_relative_to('/root') or directory.is_relative_to('/home'),
                    'Creating cwd outside the private home projection needs another filesystem adapter')
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for item in bundle.resources['files']:
        path = Path(os.fsdecode(unblob(item['path'])))
        require(path.resolve(strict=False) == path, 'Target file path contains a symlink')
        if item['kind'] == 'absent':
            require(not path.exists(), 'Saved absent target dependency already exists')
            continue
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not path.exists(), 'New target file would replace existing state')
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, stat_module.S_IMODE(item['mode']))
        with os.fdopen(descriptor, 'wb') as stream:stream.write(unblob(item['data']))
        os.chown(path, item['uid'], item['gid']);path.chmod(stat_module.S_IMODE(item['mode']))
        os.utime(path, ns=(item['mtime_ns'], item['mtime_ns']))
    return {'status': 'TARGET_FILES_PREPARED'}


def target_nano_context(state, node):
    record = state['backing_file']
    path, name = unblob(record['path']), unblob(record['filename'])
    return {'configuration': state['configuration'], 'locale': state['bootstrap']['locale'],
            'speed_encoding': 'numeric_baud', 'backing_file': resources.file_fingerprint(os.fsdecode(path), filename=name)}


def worker_phase(args):
    case, owner = inside_case(args.case)
    if args.action == 'export':
        output = Path(args.output)
        require(output.is_absolute() and output.is_relative_to(case) and output != case
                and output.resolve(strict=False) == output, 'Capture output must be inside its owned case')
        return backend.export_bundle(InnerSource(case), output)
    bundle = load_bundle(case, args.bundle)
    transaction_guard(case, owner, bundle, args.action, args.token)
    helpers = verify_helpers(args.helpers_dir) if args.helpers_dir else None
    nodes = bundle.nodes
    if args.action == 'materialize':
        resources.seccomp_mode(resources.fields(owner['root_pid']))
        return materialize(case, bundle)
    if args.action == 'wait-child':
        node = nodes[args.application];pid = node['virtual_pid']
        wait_for(lambda: Path(f'/proc/{pid}/exe').exists() and sha(f'/proc/{pid}/exe') == node['exe_sha256']
                 and syscall(pid) == 0, 'Native Nano did not reach input')
        actual = [blob(value) for value in Path(f'/proc/{pid}/environ').read_bytes().rstrip(b'\0').split(b'\0')]
        require(actual == node['startup_environment'], 'Native Nano startup environment differs')
        return {'status': 'NATIVE_CHILD_READY'}
    if args.action == 'bash':
        node = nodes[args.application];state = bundle.read_application(node['id']);guard = fresh_guard(case, node)
        children = [row for row in nodes.values() if row['parent'] == node['id']]
        child = children[0] if children else None
        try:
            return bash.import_live(state, guard, case / ('bash-' + str(node['virtual_pid'])), begin_import=guard.begin_import,
                kernel_context={'cwd': node['cwd'], 'umask': node['umask']},
                child_argv=[unblob(value) for value in child['argv']] if child else None,
                child_environment=[unblob(value) for value in child['startup_environment']] if child else None,
                helper=helpers / 'bash_heap.so' if helpers else None)
        finally:guard.close()
    if args.action == 'nano':
        node = nodes[args.application];parent = nodes[node['parent']];group = app_group(case)
        holding = group / ('hold-' + str(parent['virtual_pid']));holding.mkdir()
        (holding / 'cgroup.procs').write_text(str(parent['virtual_pid']));freeze(holding, 1)
        guard = fresh_guard(case, node)
        try:
            state = bundle.read_application(node['id'])
            result = nano.import_live(state, guard, case, target_nano_context(state, node), guard.begin_import)
            require(stat_pid(node['virtual_pid'])['tpgid'] == node['pgid'], 'Nano foreground was lost')
        finally:
            guard.close();freeze(holding, 0);(group / 'cgroup.procs').write_text(str(parent['virtual_pid']));holding.rmdir()
        wait_for(lambda: syscall(parent['virtual_pid']) == 61, 'Parent did not return to native wait4')
        return result
    if args.action == 'finalize-bash':
        node = nodes[args.application];child = next(row for row in nodes.values() if row['parent'] == node['id'])
        parent_guard = ProcessGuard(node['virtual_pid'], expected_exe_sha256=node['exe_sha256'])
        child_guard = ProcessGuard(child['virtual_pid'], expected_exe_sha256=child['exe_sha256'])
        marker = case / ('finalize-' + str(node['virtual_pid']) + '.started')
        def begin():
            descriptor = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600);os.close(descriptor)
        try:
            return bash.finalize_child(bundle.read_application(node['id']), parent_guard,
                case / ('bash-' + str(node['virtual_pid'])), child_guard,
                case / ('bash-final-' + str(node['virtual_pid'])), begin_finalize=begin)
        finally:parent_guard.close();child_guard.close()
    if args.action == 'tmux':
        group = app_group(case);producers = group / 'hydrate-producers';producers.mkdir()
        descendants = [node for node in nodes.values() if node['role'] != 'tmux']
        for node in descendants:(producers / 'cgroup.procs').write_text(str(node['virtual_pid']))
        freeze(producers, 1);time.sleep(.3)
        root = nodes[bundle.resources['root']]
        guard = fresh_guard(case, root)
        class Context:
            pid = root['virtual_pid'];socket = owner['socket'];workdir = case;fresh_target = True
            def assert_owned(self):guard.assert_owned()
        try:
            state = bundle.read_application(root['id'])
            return tmux.import_owned(Context(), state, {'mapping': read(case / 'mapping.json'),
                'grid_records': bundle.iter_grid_records, 'debug_file': args.debug,
                'helper': helpers / 'grid_native.so' if helpers else None,
                'process_resources': {'cwd': root['cwd'], 'umask': root['umask']}})
        finally:
            guard.close();freeze(group, 1)
            for node in descendants:(group / 'cgroup.procs').write_text(str(node['virtual_pid']))
            (producers / 'cgroup.freeze').write_text('0');producers.rmdir();freeze(group, 0)
    if args.action == 'resources':
        guards = {node['virtual_pid']: fresh_guard(case, node) for node in nodes.values()}
        group = app_group(case)
        try:
            freeze(group, 1)
            resources.apply_kernel_resources(bundle.resources, guards)
        finally:
            freeze(group, 0)
            for guard in guards.values():guard.close()
        return {'status': 'TARGET_KERNEL_RESOURCES_APPLIED'}
    raise UnsupportedState('Unknown private provider worker action')


def initialize_state(root):
    root = Path(root)
    require(root == HOST_ROOT and root.resolve(strict=False) == root, 'Semantic host state prefix differs')
    parent = root.parent
    parent.mkdir(mode=0o700, exist_ok=True)
    parent_fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(parent_fd)
        require(info.st_uid == 0 and info.st_mode & 0o022 == 0, 'Unsafe shared state directory')
        fcntl.flock(parent_fd, fcntl.LOCK_EX)
        if not root.exists():
            root.mkdir(mode=0o700)
            descriptor = os.open(root / 'OWNER', os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'w') as stream:
                stream.write(STATE_MARKER)
                stream.flush()
                os.fsync(stream.fileno())
        marker = root / 'OWNER'
        require(not root.is_symlink() and root.stat().st_uid == 0
                and stat_module.S_IMODE(root.stat().st_mode) == 0o700
                and not marker.is_symlink() and marker.is_file()
                and marker.read_text() == STATE_MARKER, 'Unowned semantic state root')
    finally:
        os.close(parent_fd)
    for name in ['instances', 'runtime']:
        path = root / name
        path.mkdir(mode=0o700, exist_ok=True)
        require(path.resolve(strict=True) == path and path.stat().st_uid == 0
                and stat_module.S_IMODE(path.stat().st_mode) == 0o700, 'Unsafe semantic state directory')
    return root


def listener_path(graph):
    node = next(row for row in graph['processes'] if row['id'] == graph['root'])
    sockets = [row for row in node['descriptors'] if row['kind'] == 'listener']
    require(len(sockets) == 1, 'Expected exactly one tmux server listener')
    path = Path(os.fsdecode(unblob(sockets[0]['path'])))
    require(path.name == 'server.sock', 'Native provider requires the owned server.sock endpoint')
    return path


def create_owned(*, name, session='work', lab_root=None, helpers_dir=None):
    """Create a normal empty owned source, without adopting any existing PID."""
    require(os.geteuid() == 0 and isinstance(name, str) and re.fullmatch('[a-z][a-z0-9_-]{0,31}', name),
            'Creating an owned semantic source requires root and a valid instance name')
    require(isinstance(session, str) and re.fullmatch('[A-Za-z0-9_-]{1,64}', session), 'Invalid initial session name')
    lab_root = Path(lab_root) if lab_root is not None else None
    require(lab_root is None or lab_root == LAB_ROOT, 'Explicit isolated lab prefix differs')
    helpers = verify_helpers(helpers_dir) if helpers_dir else None
    for executable, (_, digest) in resources.ROLES.items():
        require(sha(executable) == digest, 'Native application ELF differs: ' + executable)
    arguments = dict(root_pid=101, desired_pids=[101, 201], pty_slots=1, socket_dir='/tmp/semantic')
    if lab_root is not None:
        binary = helpers / 'pid-factory' if helpers else build_helper(lab_root / 'helpers')
        factory = Factory.launch_lab(lab_root, binary, **arguments)
    else:
        root = initialize_state(HOST_ROOT)
        binary = helpers / 'pid-factory' if helpers else build_helper(root / 'runtime' / 'native-bin')
        factory = Factory.launch_host(root, name, binary, private_home=True, **arguments)
    try:
        def command(*arguments):
            factory.assert_owned()
            return factory.run(['/usr/bin/tmux', '-N', '-S', factory.owner['socket'], *arguments],
                               capture_output=True, text=True, timeout=30).stdout.strip()
        for variable in ['LC_ALL', 'LC_CTYPE']:
            command('set-environment', '-gu', variable)
        command('set-environment', '-g', 'LANG', 'C.UTF-8')
        command('set-environment', '-g', 'HISTFILE', '/root/.bash_history')
        command('set-option', '-gw', 'automatic-rename', 'off')
        factory.arm(101, 201, 0)
        pane = command('new-session', '-d', '-s', session, '-n', 'shell', '-x', '100', '-y', '30',
                       '-c', '/root', '-e', 'LANG=C.UTF-8', '-e', 'HISTFILE=/root/.bash_history',
                       '-e', 'BASH_ENV=', '-e', 'ENV=', '-P', '-F', '#{pane_pid}|#{pane_tty}',
                       '/usr/bin/bash', '--noprofile', '--norc', '--login', '-i')
        factory.after()
        require(pane == '201|/dev/pts/0', 'Fresh source PID/PTY constructor differs')
        factory.handoff()
        private_json(factory.case / 'semantic-instance.json', {'schema': 1, 'backend': backend.BACKEND,
            'name': name, 'nano_startup': {}, 'origin': 'fresh-managed-source'})
        os.close(open_runtime_lock(factory.case))
        result = {'status': 'SEMANTIC_SOURCE_CREATED', 'instance': name, 'session': session,
                  'owner': str(factory.case / 'constructor-owner.json'), 'socket': factory.owner['socket'],
                  'private_home': True, 'startup_files_loaded': False, 'legacy_runtime_modified': False}
        # This is publication of an ordinary fresh shell, not a claim that a
        # semantic import or native checkpoint qualification has occurred.
        private_json(factory.case / 'semantic-activated.json', {**result, 'status': 'SEMANTIC_SOURCE_INSTANCE_READY'})
        return result
    except BaseException:
        factory.stop()
        raise


def compare_application(node, left, right, left_bundle, right_bundle):
    if node['role'] == 'bash':
        result = bash.compare_states(left, right)
        require(result['status'] == 'BASH_USER_SEMANTICS_EQUAL', 'Bash independent semantic readback differs: ' + node['id'])
    elif node['role'] == 'nano':
        require(nano.semantic_digest(left) == nano.semantic_digest(right), 'Nano independent semantic readback differs')
        result = {'semantic_sha256': nano.semantic_digest(left)}
    else:
        left = dict(left);right = dict(right)
        left.pop('grid_payload');right.pop('grid_payload')
        require(left == right, 'Tmux independent object graph readback differs')
        missing = object();count = 0
        for first, second in itertools.zip_longest(left_bundle.iter_grid_records(), right_bundle.iter_grid_records(), fillvalue=missing):
            require(first == second, 'Tmux independent grid/scrollback readback differs at record ' + str(count))
            count += 1
        result = {'grid_records': count}
    return {'status': 'APPLICATION_VERIFIED', 'application': node['id'], 'independent_readback': True, 'details': result}


def compare_bundles(expected, actual):
    require(set(expected.nodes) == set(actual.nodes), 'Readback application coverage differs')
    reports = [compare_application(node, expected.read_application(identifier), actual.read_application(identifier), expected, actual)
               for identifier, node in expected.nodes.items()]
    result = resources.compare_graphs(expected.resources, actual.resources)
    require(result['status'] == 'RESOURCES_VERIFIED', 'Independent kernel/resource readback differs')
    return {'status': 'SEMANTIC_AND_RESOURCES_VERIFIED', 'independent_readback': True,
            'applications': reports, 'resources': result}


class LinuxProvider:
    """Fresh private-home restoration. Merely constructing this has no effects."""
    def __init__(self, *, name, tmux_debug, criu_runtime, lab_root=None, helpers_dir=None):
        require(isinstance(name, str) and re.fullmatch('[a-z][a-z0-9_-]{0,31}', name), 'Invalid semantic instance name')
        self.name = name;self.debug = Path(tmux_debug).absolute();self.runtime = Path(criu_runtime).absolute()
        self.lab_root = Path(lab_root) if lab_root is not None else None
        self.helpers_dir = Path(helpers_dir).absolute() if helpers_dir is not None else None
        require(self.lab_root is None or self.lab_root == LAB_ROOT, 'Explicit lab prefix differs')

    def transaction(self, graph, manifest):
        return RestoreTransaction(self, graph, manifest)


class RestoreTransaction:
    def __init__(self, provider, graph, manifest):
        self.provider = provider;self.graph = graph;self.manifest = manifest
        self.factory = None;self.readback = None;self.bundle = None;self.activated = False
        self.activation_report = None
        self.prepared = False;self.hydrated = False;self.checkpoint = None

    def prepare(self):
        # All archive/adapter/resource validation has already completed. Check
        # native assets before construction and do not download executable code.
        require(os.geteuid() == 0, 'Native semantic restoration requires root in the owned Linux environment')
        from .adapters.tmux.memory import PROFILE_PATH
        from .native.checkpoint import verify_criu
        require(self.provider.debug.resolve(strict=True) == self.provider.debug
                and sha(self.provider.debug) == read(PROFILE_PATH)['debug_sha256'], 'Pinned tmux DWARF is required')
        verify_criu(self.provider.runtime)
        for executable, (_, digest) in resources.ROLES.items():
            require(sha(executable) == digest, 'Native application ELF differs: ' + executable)
        if self.provider.helpers_dir is not None:verify_helpers(self.provider.helpers_dir)
        require(shutil.which('dirname') is not None, 'Required CRIU launcher tool is absent from controller PATH: dirname')
        for tool in ['/usr/bin/gdb', '/usr/bin/nsenter', '/usr/bin/python3'] + ([] if self.provider.helpers_dir else ['/usr/bin/gcc']):
            require(Path(tool).is_file(), 'Required native tool is absent: ' + tool)
        self.prepared = True

    def authorize(self, action):
        self.factory.assert_owned()
        receipt = read(self.factory.case / 'semantic-transaction.json')
        require(not (self.factory.case / 'semantic-activated.json').exists() and receipt['phase'] == 'hydrating',
                'Target transaction is no longer unpublished')
        receipt['worker_action'] = action;receipt['token'] = uuid.uuid4().hex + uuid.uuid4().hex
        private_json(self.factory.case / 'semantic-transaction.json', receipt)
        return receipt['token']

    def phase(self, action, **arguments):
        token = self.authorize(action)
        return run_worker(self.factory, action, bundle=self.input, token=token,
                          helpers_dir=self.provider.helpers_dir, **arguments)

    def command(self, *arguments):
        self.factory.assert_owned()
        require(not (self.factory.case / 'semantic-activated.json').exists(), 'Published target cannot be constructed again')
        return self.factory.run(['/usr/bin/tmux', '-N', '-S', self.factory.owner['socket'], *map(str, arguments)],
                                capture_output=True, timeout=45).stdout.decode().strip()

    def hydrate(self, bundle):
        require(self.prepared and self.factory is None and bundle.verified, 'Target lifecycle order differs')
        self.bundle = bundle
        # Establish every application-specific prerequisite before creating a
        # target. Nano constructor configuration must reproduce startup facts.
        receipts = {}
        environments = {}
        for node in bundle.nodes.values():
            state = bundle.read_application(node['id'])
            if node['role'] == 'bash':
                environments[node['id']] = bash.construction_environment(state)
                children = [row for row in bundle.nodes.values() if row['parent'] == node['id']]
                if children:
                    child = children[0]
                    bash.nano_launch_line(state, [unblob(value) for value in child['argv']])
                    bash.child_environment_vector(state, [unblob(value) for value in child['startup_environment']])
                    require(child['cwd'] == node['cwd'] and child['umask'] == node['umask'],
                            'Initial Nano constructor requires its parent cwd and umask')
            elif node['role'] == 'nano':
                require(state['configuration']['mode'] == 'ignore' and state['configuration']['startup_verified'] is True,
                        'Initial Linux provider requires explicitly verified Nano -I startup; captured nanorc needs a constructor adapter')
                argv = [unblob(value) for value in node['argv']]
                require(b'-I' in argv or b'--ignorercfiles' in argv, 'Nano ignore-configuration provenance has no startup switch')
                quote = unblob(state['configuration']['quote_pattern'])
                require(b'--quotestr=' + quote in argv, 'Nano quote regex needs an explicit authoritative startup argument')
                receipts[node['id']] = {'argv': node['argv'], 'configuration': state['configuration'],
                                        'locale': state['bootstrap']['locale']}
            del state
        socket = listener_path(self.graph)
        arguments = dict(root_pid=bundle.nodes[self.graph['root']]['virtual_pid'],
                         desired_pids=[node['virtual_pid'] for node in bundle.nodes.values()],
                         pty_slots=max(pty['index'] for pty in self.graph['ptys']) + 1,
                         clocks=self.graph['clocks'], socket_dir=str(socket.parent))
        if self.provider.lab_root is not None:
            binary = self.provider.helpers_dir / 'pid-factory' if self.provider.helpers_dir else build_helper(self.provider.lab_root / 'helpers')
            self.factory = Factory.launch_lab(self.provider.lab_root, binary, **arguments)
        else:
            root = initialize_state(HOST_ROOT)
            binary = self.provider.helpers_dir / 'pid-factory' if self.provider.helpers_dir else build_helper(root / 'runtime' / 'native-bin')
            self.factory = Factory.launch_host(root, self.provider.name, binary, private_home=True, **arguments)
        case = self.factory.case
        self.input = case / 'input-bundle'
        shutil.copytree(bundle.reader.path, self.input)
        backend.verify_bundle(self.input)
        owner = self.factory.owner
        private_json(case / 'semantic-transaction.json', {'schema': 1, 'phase': 'hydrating', 'case': str(case),
            'boot_id': owner['boot_id'], 'init_pid': owner['init_pid'], 'init_start_ticks': owner['init_start_ticks'],
            'inner_namespaces': owner['inner_namespaces'], 'manifest_sha256': sha(self.input / 'manifest.json'),
            'name': self.provider.name, 'worker_action': None, 'token': None})
        fresh = case / 'fresh';fresh.mkdir(mode=0o700)
        for node in bundle.nodes.values():
            descriptor = os.open(fresh / node['id'].replace(':', '_'), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(descriptor)
        private_json(case / 'semantic-instance.json', {'schema': 1, 'backend': backend.BACKEND,
            'name': self.provider.name, 'source_manifest_sha256': sha(self.input / 'manifest.json'), 'nano_startup': receipts})
        self.phase('materialize')
        transaction = self
        class Context:
            pid = owner['root_pid'];socket = owner['socket'];workdir = case;fresh_target = True
            def assert_owned(self):
                transaction.factory.assert_owned()
                require(not (case / 'semantic-activated.json').exists(), 'Target is already active')
            def run_tmux(self, arguments):
                # Only constructor commands get these explicit inert environment
                # entries. No saved exported function or loader setting runs.
                if arguments[0] in ['new-session', 'new-window', 'split-window']:
                    argv = list(arguments);position = argv.index('/usr/bin/bash')
                    environment = environments[current_step['process']]
                    for key, value in environment.items():
                        argv[position:position] = ['-e', key + '=' + value];position += 2
                    arguments = argv
                return transaction.command(*arguments)
            def spawn_argv(self, step):
                state = bundle.read_application(step['process'])
                login = state['process']['shell_scalars']['login_shell']
                return ['/usr/bin/bash', '--noprofile', '--norc', *(['--login'] if login else []), '-i']
        current_step = {}
        def before(step):
            current_step.clear();current_step.update(step)
            for key in ['LC_ALL', 'LC_CTYPE']:self.command('set-environment', '-gu', key)
            self.factory.arm(owner['root_pid'], bundle.nodes[step['process']]['virtual_pid'], int(step['pty'].split(':')[1]))
        def after(step, actual):
            self.factory.after()
            require(actual['pane_pid'] == bundle.nodes[step['process']]['virtual_pid'] and
                    actual['pane_tty'] == '/dev/pts/' + step['pty'].split(':')[1], 'Native PID/PTY constructor differs')
        state = bundle.read_application(self.graph['root'])
        mapping = tmux.construct_owned(Context(), state, before_spawn=before, after_spawn=after)
        del state
        private_json(case / 'mapping.json', mapping)
        reports = {}
        for node in bundle.nodes.values():
            if node['role'] != 'bash':continue
            reports[node['id']] = self.phase('bash', application=node['id'])
            children = [row for row in bundle.nodes.values() if row['parent'] == node['id']]
            if children:
                child = children[0]
                require(reports[node['id']].get('constructor_line_loaded') is True, 'Foreground native line was not preloaded')
                pane = next(row for row in mapping['spawned'] if row['pane_pid'] == node['virtual_pid'])
                self.factory.arm(node['virtual_pid'], child['virtual_pid'], -1)
                self.command('send-keys', '-t', '%' + str(pane['pane_id']), 'Enter')
                self.factory.after();self.phase('wait-child', application=child['id'])
                reports[child['id']] = self.phase('nano', application=child['id'])
                reports[node['id'] + ':final'] = self.phase('finalize-bash', application=node['id'])
        self.factory.handoff()
        reports['tmux'] = self.phase('tmux', debug=self.provider.debug)
        reports['resources'] = self.phase('resources')
        private_json(case / 'import-results.json', reports)
        readback_path = case / 'semantic-readback'
        run_worker(self.factory, 'export', output=readback_path)
        self.readback = backend.Bundle(readback_path);self.readback.verify()
        self.hydrated = True

    def verify_application(self, node, state, bundle):
        require(self.hydrated, 'Independent target readback is absent')
        return compare_application(node, state, self.readback.read_application(node['id']), bundle, self.readback)

    def verify_resources(self):
        require(self.hydrated, 'Independent target readback is absent')
        return resources.compare_graphs(self.graph, self.readback.resources)

    def native_checkpoint_proof(self):
        from .native.checkpoint import qualify_roundtrip
        require(self.hydrated, 'Cannot checkpoint before semantic hydration/readback')
        parent = self.provider.lab_root if self.provider.lab_root is not None else HOST_ROOT / 'checkpoints'
        parent.mkdir(mode=0o700, exist_ok=True)
        require(parent.resolve(strict=True) == parent and stat_module.S_IMODE(parent.stat().st_mode) == 0o700, 'Unsafe native checkpoint parent')
        destination = parent / ('checkpoint-' + uuid.uuid4().hex)
        self.checkpoint_path = destination
        def verifier(clone):
            output = clone.case / 'semantic-readback'
            run_worker(clone, 'export', output=output)
            actual = backend.Bundle(output);actual.verify()
            return compare_bundles(self.bundle, actual)
        proof, clone = qualify_roundtrip(self.factory, destination, self.graph, runtime_dir=self.provider.runtime,
                                        verifier=verifier, readback_assets=('semantic-instance.json',))
        clone.stop()
        self.checkpoint = proof
        private_json(self.factory.case / 'native-proof.json', proof)
        return proof

    def activate(self):
        require(self.hydrated and self.checkpoint and self.checkpoint['status'] == 'NATIVE_CHECKPOINT_ROUNDTRIP_VERIFIED'
                and self.checkpoint['restored'] is True, 'Activation requires independent native checkpoint proof')
        self.factory.assert_owned()
        report = {'status': 'SEMANTIC_INSTANCE_ACTIVE', 'instance': self.provider.name,
                  'owner': str(self.factory.case / 'constructor-owner.json'), 'socket': self.factory.owner['socket'],
                  'native_checkpoint': str(self.checkpoint_path),
                  'private_home': True, 'legacy_runtime_modified': False}
        require(not (self.factory.case / 'semantic-activated.json').exists(), 'Target has already been published')
        self.activation_report = report
        os.close(open_runtime_lock(self.factory.case))
        receipt = read(self.factory.case / 'semantic-transaction.json');receipt.update(phase='active', token=None, worker_action=None)
        private_json(self.factory.case / 'semantic-transaction.json', receipt)
        # Publication is the final write. If the controller is interrupted just
        # after its atomic rename, abort() recognizes only this transaction's
        # exact committed record and never stops the now-visible instance.
        private_json(self.factory.case / 'semantic-activated.json', report)
        self.activated = True
        return report

    def publication_committed(self):
        if self.activation_report is None or self.factory is None:
            return False
        path = self.factory.case / 'semantic-activated.json'
        try:
            info = path.lstat()
            return (stat_module.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat_module.S_IMODE(info.st_mode) == 0o600
                    and read(path) == self.activation_report
                    and read(self.factory.case / 'semantic-transaction.json')['phase'] == 'active')
        except (OSError, ValueError, KeyError):
            return False

    def abort(self):
        if self.factory is not None and not self.activated:
            self.factory.assert_owned()
            if self.publication_committed():
                self.activated = True
                return
            self.factory.stop()
            receipt_path = self.factory.case / 'semantic-transaction.json'
            if receipt_path.is_file():
                receipt = read(receipt_path);receipt.update(phase='aborted', token=None, worker_action=None)
                private_json(receipt_path, receipt)


def worker_main(argv=None):
    parser = argparse.ArgumentParser(description='Private guarded semantic namespace worker')
    parser.add_argument('_worker', choices=['_worker'])
    parser.add_argument('action', choices=['export', 'materialize', 'wait-child', 'bash', 'nano', 'finalize-bash', 'tmux', 'resources'])
    parser.add_argument('--case', required=True);parser.add_argument('--bundle');parser.add_argument('--output')
    parser.add_argument('--application');parser.add_argument('--debug');parser.add_argument('--token')
    parser.add_argument('--helpers-dir')
    args = parser.parse_args(argv);os.umask(0o077)
    print(json.dumps(worker_phase(args), sort_keys=True))


if __name__ == '__main__':
    worker_main()
