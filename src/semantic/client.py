"""Host semantic client using the already validated private-PTY relay."""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys

from .codec import require
from .native.factory import Factory, identity, sha, stat_pid, write_private

ROOT = Path('/srv/arch-m2m/semantic')


def relay_module():
    path = Path(__file__).resolve().parents[1] / 'runtime/native_client.py'
    spec = importlib.util.spec_from_file_location('_semantic_owned_native_client', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # Configuration only: no validation predicate in the pinned relay changes.
    module.BASE = ROOT
    module.RUNTIME = ROOT / 'runtime'
    return module


def run_client(owner_path, *, session=None, arguments=None):
    owner_path = Path(owner_path).resolve(strict=True)
    require(owner_path.name == 'constructor-owner.json' and owner_path.parent.parent == ROOT / 'instances',
            'Interactive semantic access currently requires an owned host instance')
    require(os.geteuid() == 0, 'Semantic client requires root on the host')
    factory = Factory(owner_path.parent)
    require(factory.owner['phase'] == 'supervising', 'Constructor has not handed off to its native supervisor')
    publication = factory.case / 'semantic-activated.json'
    require(publication.is_file() and json.loads(publication.read_text()).get('status') in
            ['SEMANTIC_INSTANCE_ACTIVE', 'SEMANTIC_SOURCE_INSTANCE_READY'],
            'The semantic instance has not been published')
    lock = factory.case / 'runtime.lock'
    descriptor = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
                'Invalid semantic operation lock')
        fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        factory.assert_owned()
        group = Path(factory.owner['clock_proof']['app_cgroup'])
        require('frozen 0' in (group / 'cgroup.events').read_text(), 'Semantic application group is frozen')
        matches = []
        for value in (group / 'cgroup.procs').read_text().split():
            host_pid = int(value)
            status = Path(f'/proc/{host_pid}/status').read_text()
            numbers = next(line for line in status.splitlines() if line.startswith('NSpid:')).split()[1:]
            if int(numbers[-1]) == factory.owner['root_pid']:
                matches.append(host_pid)
        require(len(matches) == 1, 'Semantic server PID is absent or ambiguous')
        server = matches[0]
        init = factory.owner['init_pid']
        report = {'schema': 'arch-m2m-host-runtime-v1', 'instance': str(factory.case),
                  'boot_id': factory.owner['boot_id'],
                  'init_host_pid': init, 'init_start_ticks_host': factory.owner['init_start_ticks'],
                  'server_host_pid': server, 'server_start_ticks_host': stat_pid(server)['start_ticks'],
                  'server_inner_pid': factory.owner['root_pid'],
                  'pid_namespace': factory.owner['inner_namespaces']['pid'],
                  'mount_namespace': factory.owner['inner_namespaces']['mnt'],
                  'host_time_namespace': os.readlink('/proc/self/ns/time'),
                  'app_time_namespace': os.readlink(f'/proc/{server}/ns/time'),
                  'host_root_identity': identity('/'),
                  'supervisor_exe_sha256': factory.owner['supervisor_exe_sha256'],
                  'supervisor_script_path': factory.owner['supervisor_path'],
                  'supervisor_script_sha256': factory.owner['supervisor_sha256'],
                  'tmux_exe_sha256': sha(f'/proc/{server}/exe'),
                  'app_cgroup_host_path': str(group), 'app_cgroup_identity': identity(group),
                  'socket_logical': factory.owner['socket'], 'operation_lock': str(lock)}
        require(report['tmux_exe_sha256'] == 'f4d25f698c2eae25b742ad8a6d4cb8c7c5309a6ebf586e4e541fc9655de10660',
                'Semantic server executable differs')
        client_owner = factory.case / 'client-owner.json'
        metadata_lock = os.open(factory.case / 'client-metadata.lock',
                                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(metadata_lock, fcntl.LOCK_EX)
            if client_owner.exists():
                require(not client_owner.is_symlink() and json.loads(client_owner.read_text()) == report,
                        'Existing client identity record differs; do not overwrite another runtime')
            else:
                write_private(client_owner, report)
        finally:
            os.close(metadata_lock)
        module = relay_module()
        previous = sys.argv
        sys.argv = ['semantic-native-client', '--owner', str(client_owner)]
        if arguments is None:
            sys.argv += ['attach'] + (['--session', session] if session is not None else [])
        else:
            sys.argv += ['cli', '--', *arguments]
        try:
            return module.main()
        finally:
            sys.argv = previous
    finally:
        os.close(descriptor)
