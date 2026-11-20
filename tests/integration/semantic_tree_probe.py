#!/usr/bin/env python3
"""Real semantic four-process probe, only in the separately owned Arch lab.

This is synthetic qualification, not a command to operate on a user's tree.
The portable bundle contains data; target register/code state is created fresh.
"""
from pathlib import Path
import argparse
import fcntl
import hashlib
import itertools
import json
import os
import signal
import stat
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from semantic.archive import ArchiveWriter, ArchiveReader
from semantic.codec import blob, unblob, dumps
from semantic.memory import ProcMemory
from semantic.ownership import ProcessGuard, CaptureFreeze
from semantic.native.factory import Factory, build_helper, stat_pid
from semantic import resources as resource_api
from semantic.adapters import tmux, bash, nano
from semantic.adapters.nano.boundary import certify as certify_nano

TMUX_SHA = 'f4d25f698c2eae25b742ad8a6d4cb8c7c5309a6ebf586e4e541fc9655de10660'
BASH_SHA = bash.ELFS['bash']['sha256']
BASE = Path('/work/semantic/native')
SOCKET_DIR = '/tmp/semantic'
NANO_ARGV = [b'/usr/bin/nano', b'-I', b'-w', b'--quotestr=x', b'document.txt']
FILE_BYTES = b'alpha public line\nbeta public line\n'
FILE_TIME = 1700000000123456789
PIDS = {'tmux': 101, 'parent': 201, 'prompt': 202, 'nano': 301}


def need(value, message):
    if not value:
        raise RuntimeError(message)


def save(path, data):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.new')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(dumps(data) + b'\n'); output.flush(); os.fsync(output.fileno())
    temporary.replace(path)


def read(path): return json.loads(Path(path).read_text())

def sha(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def private_case(case):
    case = Path(case).resolve(strict=True)
    need(case.parent == BASE, 'Probe case is outside the owned lab prefix')
    if (case / 'CONSTRUCTOR_OWNER').is_file():
        need((case / 'CONSTRUCTOR_OWNER').read_text() == 'semantic-native-constructor-v1\n', 'Constructor marker differs')
        owner=read(case/'constructor-owner.json')
    else:
        need((case/'NATIVE_RESTORE_OWNER').read_text()=='semantic-native-checkpoint-restore-v1\n','Native restore marker differs')
        owner=read(case/'restored-owner.json')
    need(os.fsencode(case) in Path('/proc/1/cmdline').read_bytes().split(b'\0'),
         'Worker must run inside this case PID/mount/time namespace')
    need(all(os.readlink('/proc/self/ns/'+name)==owner['inner_namespaces'][name] for name in ['pid','mnt']),
         'Worker namespace differs from the private case owner')
    return case


def group_for(case):
    group = Path(read(case / 'clock-proof.json')['app_cgroup'])
    need(group == Path('/sys/fs/cgroup') / (case.name + '-apps'), 'Unexpected private app cgroup')
    return group


def freeze(group, value):
    identity = group.stat().st_ino
    (group / 'cgroup.freeze').write_text(str(value))
    deadline = time.monotonic() + 8
    while 'frozen ' + str(value) not in (group / 'cgroup.events').read_text():
        need(group.stat().st_ino == identity and time.monotonic() < deadline, 'Owned freezer did not settle')
        time.sleep(.01)


def syscall(pid):
    fields = Path('/proc/%d/syscall' % pid).read_text().split()
    return int(fields[0]) if fields and fields[0].lstrip('-').isdigit() else None


def await_condition(check, label, timeout=10):
    deadline = time.monotonic() + timeout
    while not check():
        need(time.monotonic() < deadline, 'Timed out waiting for ' + label)
        time.sleep(.025)


def cli_local(socket, *arguments):
    return subprocess.check_output(['/usr/bin/tmux', '-N', '-S', str(socket), *map(str, arguments)],
                                   stderr=subprocess.PIPE, timeout=30)


def send_local(socket, pane, content, enter=True):
    cli_local(socket, 'send-keys', '-t', pane, '-l', os.fsdecode(content))
    if enter:
        cli_local(socket, 'send-keys', '-t', pane, 'Enter')


def fingerprint(path, filename=b'document.txt', logical=b'/root/document.txt'):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOATIME | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno()); data = stream.read(); after = os.fstat(stream.fileno())
    need(before == after and stat.S_ISREG(after.st_mode) and after.st_nlink == 1, 'Backing file changed or is not ordinary')
    fields = {name: getattr(after, name) for name in ['st_dev', 'st_ino', 'st_nlink', 'st_mode', 'st_uid', 'st_gid',
                                                    'st_rdev', 'st_size', 'st_blksize', 'st_blocks']}
    for name in ['st_atim', 'st_mtim', 'st_ctim']:
        value = getattr(after, name + 'e_ns')
        fields[name] = {'tv_sec': value // 1000000000, 'tv_nsec': value % 1000000000}
    return {'filename': blob(filename), 'path': blob(logical), 'data': blob(data), 'mode': after.st_mode,
            'uid': after.st_uid, 'gid': after.st_gid, 'bytes': after.st_size, 'mtime_ns': after.st_mtime_ns,
            'dev': after.st_dev, 'ino': after.st_ino, 'stat_fields': fields}


def nano_context():
    return {'configuration': {'mode': 'ignore', 'files': [], 'startup_verified': True, 'quote_pattern': blob(b'x')},
            'backing_file': fingerprint('/root/document.txt'), 'locale': 'C.UTF-8', 'speed_encoding': 'numeric_baud'}


def module_bias(pid):
    executable = os.stat('/proc/%d/exe' % pid)
    found = []
    for line in Path('/proc/%d/maps' % pid).read_text().splitlines():
        parts = line.split()
        device = tuple(int(value, 16) for value in parts[3].split(':'))
        if parts[2] == '00000000' and int(parts[4]) == executable.st_ino and device == (os.major(executable.st_dev), os.minor(executable.st_dev)):
            found.append(int(parts[0].split('-')[0], 16))
    need(len(found) == 1, 'Executable base is ambiguous')
    return found[0]


def add_nano_boundary(guard):
    def boundary(name):
        need(name == 'nano-main-input' and guard.registers is not None, 'Nano has no current register-boundary evidence')
        guard.assert_quiescent()
        with ProcMemory(guard.pid, guard) as memory:
            return certify_nano(memory, module_bias(guard.pid), guard.registers)
    guard.boundary = boundary


def resources(pids):
    result = {}
    for role, pid in pids.items():
        row = stat_pid(pid)
        row.pop('state'); row.pop('start_ticks')
        row['cwd'] = blob(os.fsencode(os.readlink('/proc/%d/cwd' % pid)))
        status = dict(line.split(':', 1) for line in Path('/proc/%d/status' % pid).read_text().splitlines() if ':' in line)
        row['credentials'] = {name: status[name].strip() for name in ['Uid', 'Gid', 'Groups', 'Umask', 'CapEff', 'CapPrm', 'CapBnd']}
        row['signals'] = {name: status[name].strip() for name in ['SigBlk', 'SigIgn', 'SigCgt', 'SigPnd', 'ShdPnd']}
        if row['tty_nr']:
            fd = os.open('/proc/%d/fd/0' % pid, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
            try:
                row['termios'] = fcntl.ioctl(fd, 0x5401, bytes(36)).hex()
                row['winsize'] = fcntl.ioctl(fd, 0x5413, bytes(8)).hex()
            finally: os.close(fd)
        result[role] = row
    return result


def state_summary(state):
    return hashlib.sha256(dumps(state)).hexdigest()


def capture_tree(case, destination):
    case = private_case(case); group = group_for(case); cfg = read(case / 'probe.json'); pids = cfg['pids']
    guards = {role: ProcessGuard(pid, expected_exe_sha256=TMUX_SHA if role == 'tmux' else nano.ELF_SHA256 if role == 'nano' else BASH_SHA,
                                group=group) for role, pid in pids.items()}
    add_nano_boundary(guards['nano'])
    try:
        with CaptureFreeze(group, list(guards.values()), register_guards=[guards['nano']]):
            writer = ArchiveWriter(destination)
            class TmuxContext:
                pid = pids['tmux']
                def assert_owned(self): guards['tmux'].assert_quiescent()
            tmux_state = tmux.export_owned(TmuxContext(), writer)
            bash_states = {}
            for role in ['parent', 'prompt']:
                pid = pids[role]
                bash_states[role] = bash.export_live(pid, guards[role], logical_id='process:' + str(pid),
                    context={'source_frozen': True, 'mode': 'foreground-child' if role == 'parent' else 'prompt',
                             'syscall': syscall(pid), 'children': [{'application': 'nano', 'pid': pids['nano']}] if role == 'parent' else []})
            nano_state = nano.export_live(guards['nano'], nano_context())
            kernel = resource_api.capture_graph(pids['tmux'], {guard.pid: guard for guard in guards.values()})
            for path in ['/root/.bash_history', '/root/document.txt']:
                file = resource_api.file_fingerprint(path)
                kernel['files'].append({'kind': 'regular', **{key: file[key] for key in
                    ['path', 'mode', 'uid', 'gid', 'mtime_ns', 'data']}})
            resource_api.validate_graph(kernel)
            sections = {'tmux': writer.add_json('applications/tmux.json', tmux_state),
                        'nano': writer.add_json('applications/nano.json', nano_state),
                        **{role: writer.add_json('applications/' + role + '.json', value) for role, value in bash_states.items()},
                        'resources': writer.add_json('resources.json', kernel)}
            environment = [blob(value) for value in Path('/proc/%d/environ' % pids['nano']).read_bytes().split(b'\0') if value]
            manifest = writer.finish({'purpose': 'owned-public-synthetic-semantic-tree', 'application_count': len(pids),
                                      'applications': sections, 'pids': pids,
                                      'nano_startup': {'argv': cfg['nano_argv'], 'environment': environment},
                                      'clocks': kernel['clocks'],
                                      'source_calls_executed': False, 'source_registers_or_stack_serialized': False})
        reader = ArchiveReader(destination); reader.verify_all()
        report = {'status': 'SYNTHETIC_TREE_EXPORTED', 'applications': len(pids), 'tmux_panes': len(tmux_state['panes']),
                  'tmux_grids': len(tmux_state['grids']), 'source_group_thawed': 'frozen 0' in (group / 'cgroup.events').read_text(),
                  'section_hashes': {name: value['sha256'] for name, value in sections.items()}}
        save(case / (Path(destination).name + '-capture-report.json'), report)
        return report
    finally:
        for guard in guards.values(): guard.close()


def fresh_guard(case, pid, expected, name):
    marker = case / 'fresh' / name
    marker.parent.mkdir(mode=0o700, exist_ok=True)
    if not marker.exists():
        marker.write_text('owned fresh semantic target\n'); marker.chmod(0o600)
    return ProcessGuard(pid, expected_exe_sha256=expected, fresh_marker=marker)


def import_bash_phase(case, bundle, role):
    case = private_case(case); cfg = read(case / 'probe.json'); reader = ArchiveReader(bundle)
    state = reader.read_json(reader.manifest['applications'][role]['path']); pid = cfg['pids'][role]
    guard = fresh_guard(case, pid, BASH_SHA, 'bash-' + str(pid))
    try:
        child = reader.manifest['nano_startup']
        result = bash.import_live(state, guard, case / ('bash-' + role), begin_import=guard.begin_import,
                                  kernel_context={'cwd': blob(b'/root'), 'umask': 0o022},
                                  child_argv=[unblob(value) for value in child['argv']] if role == 'parent' else None,
                                  child_environment=[unblob(value) for value in child['environment']] if role == 'parent' else None)
        return {'status': result['status'], 'role': role, 'helper_unmapped': result['helper_unmapped']}
    finally: guard.close()


def import_nano_phase(case, bundle):
    case = private_case(case); cfg = read(case / 'probe.json'); reader = ArchiveReader(bundle); group = group_for(case)
    parent = cfg['pids']['parent']; child = cfg['pids']['nano']; holding = group / 'nano-parent-hold'
    holding.mkdir(); (holding / 'cgroup.procs').write_text(str(parent)); freeze(holding, 1)
    guard = fresh_guard(case, child, nano.ELF_SHA256, 'nano-' + str(child))
    try:
        state = reader.read_json(reader.manifest['applications']['nano']['path'])
        result = nano.import_live(state, guard, case, nano_context(), guard.begin_import)
        need(stat_pid(child)['tpgid'] == child and stat_pid(child)['sid'] == parent, 'Nano foreground/session lost during import')
    finally:
        guard.close(); freeze(holding, 0); (group / 'cgroup.procs').write_text(str(parent)); holding.rmdir()
    await_condition(lambda: syscall(parent) == 61, 'native parent wait4')
    return {'status': result['status'], 'foreground_child_preserved': True}


def finalize_parent_phase(case, bundle):
    case = private_case(case); cfg = read(case / 'probe.json'); reader = ArchiveReader(bundle)
    state = reader.read_json(reader.manifest['applications']['parent']['path'])
    parent = ProcessGuard(cfg['pids']['parent'], expected_exe_sha256=BASH_SHA)
    child = ProcessGuard(cfg['pids']['nano'], expected_exe_sha256=nano.ELF_SHA256)
    marker = case / 'parent-finalize.started'
    def begin():
        descriptor = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600);os.close(descriptor)
    try:
        result = bash.finalize_child(state, parent, case / 'bash-parent', child, case / 'bash-parent-final', begin_finalize=begin)
        return result
    finally: parent.close(); child.close()


def hydrate_tmux_phase(case, bundle, debug):
    case = private_case(case); cfg = read(case / 'probe.json'); reader = ArchiveReader(bundle); group = group_for(case)
    producers = group / 'producers'; producers.mkdir()
    for role in ['parent', 'prompt', 'nano']: (producers / 'cgroup.procs').write_text(str(cfg['pids'][role]))
    freeze(producers, 1);time.sleep(.4)
    guard = ProcessGuard(cfg['pids']['tmux'], expected_exe_sha256=TMUX_SHA, group=group)
    class Context:
        pid = cfg['pids']['tmux']; socket = cfg['socket']; workdir = case; fresh_target = True
        def assert_owned(self): guard.assert_owned()
    state = reader.read_json(reader.manifest['applications']['tmux']['path'])
    try:
        result = tmux.import_owned(Context(), state, {'mapping': read(case / 'mapping.json'),
            'grid_records': lambda: reader.iter_jsonl(state['grid_payload']['path']), 'debug_file': debug,
            'process_resources': {'cwd':blob(b'/root'),'umask':0o022}})
    finally:
        guard.close()
        freeze(group, 1)
        for role in ['parent', 'prompt', 'nano']: (group / 'cgroup.procs').write_text(str(cfg['pids'][role]))
        # An empty child still reports frozen1 while its ancestor is frozen.
        # Clear only its request, remove the empty owned subgroup, then thaw root.
        (producers / 'cgroup.freeze').write_text('0')
        need(not (producers / 'cgroup.procs').read_text().strip(), 'Producer subgroup is not empty')
        producers.rmdir();freeze(group, 0)
    return {'status': result['status'], 'graph_equal': result['graph_equal'],
            'native_grid_getter_equal': result['native_grid_getter_equal'], 'helper_unmapped': result['helper_unmapped']}


def materialize(case, bundle=None):
    case = private_case(case)
    if bundle is None:
        path = Path('/root/document.txt');path.write_bytes(FILE_BYTES);path.chmod(0o644);os.utime(path, ns=(FILE_TIME, FILE_TIME))
        Path('/root/.bash_history').write_bytes(b'')
        return {'status': 'PUBLIC_SOURCE_FILES_READY'}
    reader = ArchiveReader(bundle)
    graph = reader.read_json(reader.manifest['applications']['resources']['path'])
    resource_api.validate_graph(graph)
    for file in graph['files']:
        path = Path(os.fsdecode(unblob(file['path'])))
        need(path in [Path('/root/document.txt'), Path('/root/.bash_history')] and file['kind'] == 'regular',
             'Synthetic resource file path differs')
        path.write_bytes(unblob(file['data']));path.chmod(stat.S_IMODE(file['mode']));os.chown(path, file['uid'], file['gid'])
        os.utime(path, ns=(file['mtime_ns'], file['mtime_ns']))
    return {'status': 'PUBLIC_TARGET_FILES_READY'}


def nano_buffer_bytes(state):
    """Fixture's normal LF text, derived from the exported logical line graph."""
    nano.validate(state)
    main = state['objects'][state['roots']['openfile']['ref']]['fields']
    cursor = main['filetop']; lines = []
    while cursor is not None:
        line = state['objects'][cursor['ref']]['fields']
        lines.append(unblob(line['data'])); cursor = line['next']
    return b'\n'.join(lines)


def behavior_tree(case, bundle):
    """Consume a disposable migrated/restored synthetic target, never its source.

    Run only after independent full state/resource comparison. This intentionally
    changes the fixture's pending line, Nano buffer file, history, and pane count.
    """
    case = private_case(case)
    reader = ArchiveReader(bundle); reader.verify_all()
    preimage = case / 'behavior-preimage'
    if reader.manifest.get('backend') == 'native-semantic-v1':
        from semantic.backend import Bundle, export_bundle
        from semantic.linux import InnerSource, compare_bundles as compare_native_bundles
        source = Bundle(bundle); source.verify()
        activation = read(case / 'semantic-activated.json')
        transaction = read(case / 'semantic-transaction.json')
        need(activation['status'] == 'SEMANTIC_INSTANCE_ACTIVE' and transaction['phase'] == 'active' and
             transaction['manifest_sha256'] == sha(Path(bundle) / 'manifest.json'),
             'Behavior requires this fully qualified fresh target and its canonical source bundle')
        rows = list(source.nodes.values())
        children = [row for row in rows if row['role'] == 'nano']
        shells = [row for row in rows if row['role'] == 'bash']
        need(len(rows) == 4 and len(children) == 1 and len(shells) == 2, 'Canonical behavior fixture is not the four-process tree')
        child = children[0]; parent = source.nodes[child['parent']]
        prompt = next(row for row in shells if row['id'] != parent['id'])
        cfg = {'purpose': 'synthetic-semantic-four-process', 'role': 'fresh-target',
               'pids': {'tmux': source.nodes[source.resources['root']]['virtual_pid'],
                        'parent': parent['virtual_pid'], 'prompt': prompt['virtual_pid'], 'nano': child['virtual_pid']},
               'socket': activation['socket']}
        export_bundle(InnerSource(case), preimage)
        target = Bundle(preimage); target.verify()
        compare_native_bundles(source, target)
        nano_state = source.read_application(child['id'])
    else:
        cfg = read(case / 'probe.json')
        capture_tree(case, preimage)
        comparison = compare_bundles(bundle, preimage)
        need(all(value['equal'] for value in comparison.values()), 'Behavior target differs from the verified source state')
        nano_state = reader.read_json(reader.manifest['applications']['nano']['path'])
    pids = cfg['pids']
    need(cfg['purpose'] == 'synthetic-semantic-four-process' and cfg['role'] == 'fresh-target',
         'Behavior checks require a disposable synthetic target')
    need('frozen 0' in (group_for(case) / 'cgroup.events').read_text(), 'Behavior target is frozen')
    need(unblob(nano_state['backing_file']['path']) == b'/root/document.txt' and
         unblob(nano_state['backing_file']['data']) == FILE_BYTES,
         'Behavior may consume only the declared public editor fixture')
    expected_file = nano_buffer_bytes(nano_state)
    need(expected_file != FILE_BYTES, 'Synthetic source must contain an unsaved edit')
    guards = {role: ProcessGuard(pid, expected_exe_sha256=TMUX_SHA if role == 'tmux' else
                                nano.ELF_SHA256 if role == 'nano' else BASH_SHA)
              for role, pid in pids.items()}
    marker = case / 'behavior.started'
    try:
        for guard in guards.values(): guard.assert_owned()
        descriptor = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
        rows = cli_local(cfg['socket'], 'list-panes', '-a', '-F', '#{pane_pid} #{pane_id}').splitlines()
        panes = {int(row.split()[0]): row.split()[1].decode() for row in rows}
        need(set(panes) == {pids['parent'], pids['prompt']}, 'Unexpected fixture panes')
        parent_pane, prompt_pane = panes[pids['parent']], panes[pids['prompt']]

        # The source pending line is already present in native Readline. Enter
        # accepts it; no copy of that command is injected into the target.
        need(not Path('/root/continued.txt').exists(), 'Pending-line marker already exists')
        cli_local(cfg['socket'], 'send-keys', '-t', prompt_pane, 'Enter')
        await_condition(lambda: Path('/root/continued.txt').exists() and
                        Path('/root/continued.txt').read_bytes() == b'PUBLIC_VALUE\n', 'restored pending command')

        cli_local(cfg['socket'], 'send-keys', '-t', parent_pane, 'C-o')
        await_condition(lambda: b'Write to File:' in cli_local(cfg['socket'], 'capture-pane', '-p', '-t', parent_pane),
                        'native Nano write prompt')
        cli_local(cfg['socket'], 'send-keys', '-t', parent_pane, 'Enter')
        await_condition(lambda: Path('/root/document.txt').read_bytes() == expected_file, 'native Nano saved buffer')
        guards['nano'].assert_owned()
        cli_local(cfg['socket'], 'send-keys', '-t', parent_pane, 'C-x')
        await_condition(lambda: not Path('/proc/%d' % pids['nano']).exists(), 'native Nano exit and parent reap')
        await_condition(lambda: syscall(pids['parent']) == 270 and
                        stat_pid(pids['parent'])['tpgid'] == pids['parent'], 'parent Readline and foreground TTY')

        need(not Path('/root/parent-resumed.txt').exists(), 'Parent marker already exists')
        send_local(cfg['socket'], parent_pane, b'semantic_fn "$SEMANTIC_VAR" > /root/parent-resumed.txt')
        await_condition(lambda: Path('/root/parent-resumed.txt').exists() and
                        Path('/root/parent-resumed.txt').read_bytes() == b'PUBLIC_VALUE\n', 'restored function and variable')
        command = '/usr/bin/printf "PUBLIC_NEW_WINDOW\\n" > /root/new-window.txt; exec /usr/bin/bash --noprofile --norc -i'
        cli_local(cfg['socket'], 'new-window', '-d', '-t', 'semantic', '-n', 'behavior-new', '-c', '/root',
                  '/usr/bin/bash', '--noprofile', '--norc', '-c', command)
        await_condition(lambda: Path('/root/new-window.txt').exists() and
                        Path('/root/new-window.txt').read_bytes() == b'PUBLIC_NEW_WINDOW\n', 'new window and external exec')
        for role in ['tmux', 'parent', 'prompt']: guards[role].assert_owned()
        report = {'status': 'SYNTHETIC_TREE_BEHAVIOR_VERIFIED', 'pending_line_accepted_without_replay': True,
                  'nano_saved_imported_unsaved_text': True, 'nano_exit_reaped': True,
                  'parent_foreground_restored': True, 'source_function_and_variable_work': True,
                  'new_window_and_external_exec': True, 'production_tree_touched': False}
        save(case / 'behavior-report.json', report)
        return report
    finally:
        for guard in guards.values(): guard.close()


def worker(args):
    case = Path(args.case)
    if args.phase == 'materialize': return materialize(case, args.bundle)
    if args.phase == 'capture': return capture_tree(case, args.bundle)
    if args.phase in ['bash-parent', 'bash-prompt']: return import_bash_phase(case, args.bundle, args.phase.removeprefix('bash-'))
    if args.phase == 'nano': return import_nano_phase(case, args.bundle)
    if args.phase == 'finalize-parent': return finalize_parent_phase(case, args.bundle)
    if args.phase == 'tmux': return hydrate_tmux_phase(case, args.bundle, args.debug)
    if args.phase == 'behavior': return behavior_tree(case, args.bundle)
    if args.phase == 'wait':
        case = private_case(case);cfg = read(case / 'probe.json')
        await_condition(lambda: Path('/proc/%d/exe' % cfg['pids']['nano']).exists() and sha('/proc/%d/exe' % cfg['pids']['nano']) == nano.ELF_SHA256 and syscall(cfg['pids']['nano']) == 0, 'Nano main input')
        return {'status': 'NANO_INPUT_READY'}
    if args.phase == 'resources':
        case = private_case(case);return resources(read(case / 'probe.json')['pids'])
    if args.phase == 'file-metadata':
        case = private_case(case);reader=ArchiveReader(args.bundle)
        graph=reader.read_json(reader.manifest['applications']['resources']['path']);resource_api.validate_graph(graph)
        for file in graph['files']:
            path=Path(os.fsdecode(unblob(file['path'])));need(path in [Path('/root/document.txt'),Path('/root/.bash_history')], 'Unexpected fixture file')
            need(path.read_bytes()==unblob(file['data']) and path.stat().st_mode==file['mode'], 'Target fixture file content/mode changed')
            if path.stat().st_mtime_ns != file['mtime_ns']:os.utime(path,ns=(path.stat().st_atime_ns,file['mtime_ns']))
        return {'status':'FIXTURE_FILE_METADATA_MATCHES'}
    if args.phase == 'apply-resources':
        case=private_case(case);cfg=read(case/'probe.json');need(cfg.get('role')=='fresh-target','Resource writes require this fresh target fixture')
        reader=ArchiveReader(args.bundle);graph=reader.read_json(reader.manifest['applications']['resources']['path'])
        guards={node['virtual_pid']:fresh_guard(case,node['virtual_pid'],node['exe_sha256'],'resource-'+str(node['virtual_pid'])) for node in graph['processes']}
        try:resource_api.apply_kernel_resources(graph,guards)
        finally:
            for guard in guards.values():guard.close()
        return {'status':'FRESH_TARGET_KERNEL_RESOURCES_APPLIED'}
    raise RuntimeError('Unknown worker phase')


def run_inner(factory, phase, *, bundle=None, debug=None):
    command = ['/usr/bin/python3', '-I', str(Path(__file__).resolve()), 'worker', phase, '--case', str(factory.case)]
    if bundle is not None: command += ['--bundle', str(bundle)]
    if debug is not None: command += ['--debug', str(debug)]
    try:
        result = factory.run(command, capture_output=True, text=True, timeout=600)
    except subprocess.CalledProcessError as error:
        log = factory.case / (phase + '-worker-failure.private.log')
        log.write_text((error.stdout or '') + (error.stderr or '')); log.chmod(0o600)
        raise RuntimeError('Owned semantic worker failed in ' + phase + '; inspect ' + str(log)) from error
    return json.loads(result.stdout)


def outer_cli(factory, *arguments):
    result = factory.run(['/usr/bin/tmux', '-N', '-S', factory.owner['socket'], *map(str, arguments)], capture_output=True, timeout=30)
    return result.stdout.decode().strip()


def outer_send(factory, pane, text, enter=True):
    outer_cli(factory, 'send-keys', '-t', pane, '-l', os.fsdecode(text))
    if enter: outer_cli(factory, 'send-keys', '-t', pane, 'Enter')


def configure_case(factory, role):
    save(factory.case / 'probe.json', {'schema': 1, 'purpose': 'synthetic-semantic-four-process', 'pids': PIDS,
                                      'socket': factory.owner['socket'], 'nano_argv': [blob(value) for value in NANO_ARGV], 'role':role})


def make_source(binary):
    source = Factory.launch_lab(BASE, binary, root_pid=PIDS['tmux'], desired_pids=list(PIDS.values()), pty_slots=2, socket_dir=SOCKET_DIR)
    configure_case(source,'controlled-source');save(BASE/'latest-tree-probe.json',{'status':'SOURCE_CONSTRUCTING','source':str(source.case)});run_inner(source, 'materialize')
    outer_cli(source, 'set-option', '-gw', 'automatic-rename', 'off')
    source.arm(PIDS['tmux'], PIDS['parent'], 0)
    pane = outer_cli(source, 'new-session', '-d', '-s', 'semantic', '-n', 'data', '-x', '100', '-y', '30', '-c', '/root',
                     '-P', '-F', '#{pane_id}', '/usr/bin/bash', '--noprofile', '--norc', '--login', '-i');source.after()
    source.arm(PIDS['tmux'], PIDS['prompt'], 1)
    other = outer_cli(source, 'split-window', '-d', '-h', '-t', pane, '-c', '/root', '-P', '-F', '#{pane_id}',
                      '/usr/bin/bash', '--noprofile', '--norc', '--login', '-i');source.after()
    setup = (b'unset LC_ALL LC_CTYPE; export LANG=C.UTF-8; HISTFILE=/root/.bash_history; HISTSIZE=1000; '
             b'HISTCONTROL=; HISTIGNORE=; set -o history; export SEMANTIC_VAR=PUBLIC_VALUE; '
             b'declare -a semantic_array=(one two); declare -A semantic_map=([alpha]=beta); '
             b'semantic_fn () { builtin printf "%s\\n" "$1"; }; alias semantic_alias="printf public"')
    for item in [pane, other]:
        outer_send(source, item, setup);outer_send(source, item, b': PUBLIC_SEMANTIC_HISTORY')
        outer_send(source, item, b'printf "ROW-%03d\\n" {1..60}')
    time.sleep(.5)
    source.arm(PIDS['parent'], PIDS['nano'], -1)
    line = b' '.join(b"'" + value.replace(b"'", b"'\\''") + b"'" for value in NANO_ARGV)
    outer_send(source, pane, line);source.after();run_inner(source, 'wait')
    outer_send(source, pane, 'ЖX'.encode(), enter=False);time.sleep(.2)
    outer_cli(source, 'send-keys', '-t', pane, 'C-k');outer_cli(source, 'send-keys', '-t', pane, 'C-u');time.sleep(.3)
    outer_send(source, other, b'/usr/bin/printf "%s\\n" "$SEMANTIC_VAR" > /root/continued.txt', enter=False)
    source.handoff();time.sleep(.5)
    bundle = source.case / 'semantic-bundle'
    report = run_inner(source, 'capture', bundle=bundle);save(source.case / 'source-capture.json', report)
    return source, bundle


def make_target(binary, bundle, debug):
    reader = ArchiveReader(bundle);state = reader.read_json(reader.manifest['applications']['tmux']['path'])
    target = Factory.launch_lab(BASE, binary, root_pid=PIDS['tmux'], desired_pids=list(PIDS.values()), pty_slots=2,
                                clocks=reader.manifest['clocks'], socket_dir=SOCKET_DIR)
    configure_case(target,'fresh-target');save(BASE/'latest-tree-probe.json',{'status':'TARGET_CONSTRUCTING','target':str(target.case),'bundle':str(bundle)});run_inner(target, 'materialize', bundle=bundle)
    class Context:
        pid = PIDS['tmux']; socket = target.owner['socket']; workdir = target.case; fresh_target = True
        def assert_owned(self): target.assert_owned()
        def run_tmux(self, arguments): return outer_cli(target, *arguments)
        def spawn_argv(self, step): return ['/usr/bin/bash', '--noprofile', '--norc', '--login', '-i']
    def before(step): target.arm(PIDS['tmux'], int(step['process'].split(':')[1]), int(step['pty'].split(':')[1]))
    def after(step, actual):
        target.after();need(actual['pane_pid'] == int(step['process'].split(':')[1]) and
                            actual['pane_tty'] == '/dev/pts/' + step['pty'].split(':')[1], 'Native PID/PTY constructor differs')
    mapping = tmux.construct_owned(Context(), state, before_spawn=before, after_spawn=after)
    save(target.case / 'mapping.json', mapping)
    reports = {}
    reports['prompt'] = run_inner(target, 'bash-prompt', bundle=bundle)
    reports['parent'] = run_inner(target, 'bash-parent', bundle=bundle)
    parent_pane = next(row['pane_id'] for row in mapping['spawned'] if row['pane_pid'] == PIDS['parent'])
    target.arm(PIDS['parent'], PIDS['nano'], -1)
    outer_cli(target, 'send-keys', '-t', '%' + str(parent_pane), 'Enter')
    target.after();run_inner(target, 'wait')
    reports['nano'] = run_inner(target, 'nano', bundle=bundle)
    reports['parent_finalize'] = run_inner(target, 'finalize-parent', bundle=bundle)
    target.handoff()
    reports['tmux'] = run_inner(target, 'tmux', bundle=bundle, debug=debug)
    reports['kernel_resources'] = run_inner(target, 'apply-resources', bundle=bundle)
    save(target.case / 'import-results.json', reports)
    recaptured = target.case / 'semantic-readback'
    reports['recapture'] = run_inner(target, 'capture', bundle=recaptured)
    return target, recaptured, reports


def compare_grid_streams(left_reader, left_path, right_reader, right_path):
    """Compare all validated records, retaining only bounded mismatch indices."""
    missing = object(); differences = []; count = 0
    for index, (left, right) in enumerate(itertools.zip_longest(
            left_reader.iter_jsonl(left_path), right_reader.iter_jsonl(right_path), fillvalue=missing)):
        count += 1
        if left != right and len(differences) < 100: differences.append(index)
    return {'grid_equal': not differences, 'grid_records': count, 'differing_grid_records': differences}


def compare_bundles(source, target):
    a, b = ArchiveReader(source), ArchiveReader(target)
    result = {}
    for role in ['tmux', 'parent', 'prompt', 'nano', 'resources']:
        left = a.read_json(a.manifest['applications'][role]['path'])
        right = b.read_json(b.manifest['applications'][role]['path'])
        if role == 'tmux':
            left = dict(left);right = dict(right)
            lp, rp = left.pop('grid_payload'), right.pop('grid_payload')
            # A grid metadata match cannot prove actual scrollback/cell contents.
            # Consume both complete validated streams, including tail records.
            grid_comparison = compare_grid_streams(a, lp['path'], b, rp['path'])
        if role in ['parent','prompt']:
            comparison=bash.compare_states(left,right);result[role]={'equal':comparison['status']=='BASH_USER_SEMANTICS_EQUAL',**comparison}
            continue
        if role == 'resources':
            comparison=resource_api.compare_graphs(left,right);result[role]={'equal':comparison['status']=='RESOURCES_VERIFIED',**comparison}
            continue
        if role == 'nano':
            result[role] = {'equal': nano.semantic_digest(left) == nano.semantic_digest(right)}
        else:
            result[role] = {'equal': left == right}
        if role == 'tmux':
            result[role].update(grid_comparison)
            result[role]['equal'] = result[role]['equal'] and grid_comparison['grid_equal']
        if not result[role]['equal']:
            differences = []
            def walk(x, y, path=''):
                if type(x) is not type(y): differences.append(path);return
                if isinstance(x, dict):
                    if set(x) != set(y): differences.append(path + '.keys')
                    for key in set(x) & set(y): walk(x[key], y[key], path + '.' + str(key))
                elif isinstance(x, list):
                    if len(x) != len(y): differences.append(path + '.length')
                    for index,(xx,yy) in enumerate(zip(x,y)): walk(xx,yy,path+'[%d]'%index)
                elif x != y: differences.append(path)
            walk(left,right);result[role]['differences'] = differences[:100]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    run = sub.add_parser('run');run.add_argument('--allow-owned-lab', action='store_true', required=True)
    run.add_argument('--debug', type=Path, required=True)
    work = sub.add_parser('worker');work.add_argument('phase');work.add_argument('--case', required=True)
    work.add_argument('--bundle');work.add_argument('--debug')
    args = parser.parse_args();os.umask(0o077)
    if args.action == 'worker':
        print(json.dumps(worker(args), sort_keys=True));return
    need(BASE.is_dir() and os.readlink('/proc/1/exe').startswith('/usr/bin/python'), 'Owned outer lab is required')
    binary = build_helper(BASE / 'helpers')
    source, bundle = make_source(binary)
    save(BASE / 'latest-tree-probe.json', {'source': str(source.case), 'bundle': str(bundle)})
    target, recaptured, reports = make_target(binary, bundle, args.debug)
    comparison = compare_bundles(bundle, recaptured)
    expected_roles = {'tmux', 'parent', 'prompt', 'nano', 'resources'}
    passed = (set(comparison) == expected_roles and
              all(row.get('equal') is True for row in comparison.values()))
    result = {'status': 'SEMANTIC_TREE_VERIFIED' if passed else 'SEMANTIC_TREE_MISMATCH', 'source': str(source.case), 'target': str(target.case),
              'bundle': str(bundle), 'target_bundle': str(recaptured), 'reports': reports, 'comparison': comparison,
              'source_and_target_kernel_virtual_ids_preserved': comparison.get('resources', {}).get('equal') is True,
              'production_tree_touched': False,
              'native_criu_qualification_claimed': False}
    save(BASE / 'latest-tree-probe.json', result)
    print(json.dumps({'status': result['status'], 'roles_compared': len(comparison)}))
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
