"""MIT-licensed package bootstrap; never updates an existing recovery runtime."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'runtime'))
import runtime_file_profile

STATE = Path('/srv/arch-m2m/native')
OWNER = 'arch-m2m-native-runtime-v1\n'
PROFILE = 'arch-x86_64-20261116.json'
CRIU_PROFILE = runtime_file_profile.CRIU_PROFILE


class BootstrapError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise BootstrapError(message)


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def asset_paths():
    library = Path(__file__).resolve().parent.parent
    metadata = library if (library / 'profiles').is_dir() else library.parent
    require((library / 'runtime').is_dir() and (metadata / 'profiles').is_dir(),
            'Installed runtime sources or profiles are missing')
    return library, metadata


def read_profile(metadata, name):
    path = metadata / 'profiles' / name
    if name == CRIU_PROFILE:
        try:
            return runtime_file_profile.read_criu_profile(path)
        except runtime_file_profile.ClosureError as error:
            raise BootstrapError(str(error)) from error
    result = json.loads(path.read_text())
    require(result.get('schema') == 1, 'Unsupported package profile schema')
    return result


def regular_file(path):
    mode = path.lstat().st_mode
    require(stat.S_ISREG(mode), 'Expected a regular file: ' + str(path))
    return mode


def verify_criu(root, profile):
    try:
        return runtime_file_profile.check_criu_closure(root, profile)
    except runtime_file_profile.ClosureError as error:
        raise BootstrapError(str(error)) from error


def verify_sources(library, metadata):
    pins = json.loads((metadata / 'profiles/runtime-sources.sha256.json').read_text())['toolkit_files']
    for name, digest in pins.items():
        require(Path(name).name == name, 'Invalid toolkit source name')
        path = library / 'runtime' / name
        regular_file(path)
        require(sha(path) == digest, 'Packaged backend source differs: ' + name)
    return pins


def doctor(library, metadata, criu_root=None):
    profile = read_profile(metadata, PROFILE)
    checks = []

    def record(name, ok, detail):
        checks.append({'check': name, 'ok': bool(ok), 'detail': detail})

    record('platform', sys.platform.startswith('linux') and platform.machine() == 'x86_64',
           sys.platform + '/' + platform.machine())
    record('python', sys.version_info >= (3, 11) and hasattr(os, 'pidfd_open') and os.execve in os.supports_fd,
           'Python >=3.11 with Linux pidfd/fexecve required')
    for executable in ['systemctl', 'systemd-run', 'unshare', 'nsenter', 'mount', 'pacman']:
        record('command:' + executable, shutil.which(executable) is not None,
               shutil.which(executable) or 'not installed')
    record('cgroup-v2', Path('/sys/fs/cgroup/cgroup.controllers').is_file(),
           'cgroup v2 and a delegated per-instance freezer are required')
    try:
        init_exe = os.readlink('/proc/1/exe')
        initial_view = os.readlink('/proc/self/ns/pid') == os.readlink('/proc/1/ns/pid')
        record('host-init', init_exe == '/usr/lib/systemd/systemd' and initial_view,
               'Initial Arch host PID namespace with systemd is required')
    except OSError:
        record('host-init', False, 'Cannot inspect PID1; run doctor as root for this check')
    if os.geteuid() == 0:
        try:
            fields = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines()
                          if ':' in line)
            capabilities = int(fields['CapEff'].strip(), 16)
            required = (1 << 19) | (1 << 21)  # CAP_SYS_PTRACE and CAP_SYS_ADMIN
            record('capabilities', capabilities & required == required,
                   'Root requires SYS_PTRACE and SYS_ADMIN for the managed namespace profile')
        except (OSError, ValueError, KeyError):
            record('capabilities', False, 'Cannot inspect effective process capabilities')
    else:
        record('capabilities', False, 'Run doctor as root to validate restore capabilities')
    for name, entry in profile['elf_files'].items():
        try:
            matches = sha(name) == entry['sha256']
        except OSError:
            matches = False
        record('elf:' + name, matches, entry['package'] + ' ' + entry['version'])
    try:
        verify_sources(library, metadata)
        record('backend-sources', True, 'Packaged backend matches the validated source pins')
    except (OSError, ValueError, KeyError, BootstrapError) as error:
        record('backend-sources', False, str(error))
    selected = Path(criu_root) if criu_root else STATE / 'criu-runtime'
    try:
        verify_criu(selected, read_profile(metadata, CRIU_PROFILE))
        record('criu-closure', True, str(selected))
    except (OSError, ValueError, KeyError, BootstrapError) as error:
        record('criu-closure', False, str(error))
    return {'status': 'PROFILE_MATCH' if all(row['ok'] for row in checks) else 'PROFILE_MISMATCH',
            'profile': profile['name'], 'hardware_independent': False,
            'cpu_compatibility': 'A specific checkpoint still requires CRIU cpuinfo verification',
            'state_root': str(STATE), 'checks': checks}


def initialize(library, metadata, criu_root, state=STATE):
    require(os.geteuid() == 0, 'init requires root')
    state = Path(state)
    require(state.is_absolute() and state.resolve(strict=False) == state,
            'State path must be absolute and have no symlinked ancestors')
    require(not state.exists() and not state.is_symlink(),
            'State already exists; init never overwrites or upgrades it')
    if state == STATE:
        shared = state.parent
        require(shared.resolve(strict=False) == shared
                and shared.parent.stat().st_uid == 0 and not shared.parent.stat().st_mode & 0o022,
                'Unsafe state root parent')
        shared.mkdir(mode=0o700, exist_ok=True)
    require(state.parent.is_dir(), 'State parent directory must already exist')
    parent = state.parent.stat()
    require(parent.st_uid == 0 and not parent.st_mode & 0o022,
            'State parent must be root-owned and not writable by group/others')
    pins = verify_sources(library, metadata)
    report = doctor(library, metadata, criu_root)
    require(report['status'] == 'PROFILE_MATCH',
            'Environment does not match; run arch-m2m native doctor --criu-runtime DIR --json for details')
    criu_profile = read_profile(metadata, CRIU_PROFILE)
    state.mkdir(mode=0o700)  # Exclusive ownership; no recursive mkdir of arbitrary parents.
    initialized = False
    try:
        for name in ['runtime', 'profiles', 'bin', 'checkpoints', 'instances', 'verifications']:
            (state / name).mkdir(mode=0o700)
        # The pinned state runtime stays usable independently of package layout.
        trusted = state / 'profiles' / CRIU_PROFILE
        shutil.copy2(metadata / 'profiles' / CRIU_PROFILE, trusted)
        runtime_file_profile.read_criu_profile(trusted)
        for name in pins:
            shutil.copy2(library / 'runtime' / name, state / 'runtime' / name)
        for name in ['arch-m2m', 'arch-m2m-control']:
            source = library / 'frontends' / name
            regular_file(source)
            shutil.copy2(source, state / 'bin' / name)
            (state / 'bin' / name).chmod(0o755)
        shutil.copytree(criu_root, state / 'criu-runtime', symlinks=True)
        verify_criu(state / 'criu-runtime', criu_profile)
        for name, digest in pins.items():
            require(sha(state / 'runtime' / name) == digest, 'Staged backend source changed')
        receipt = {'status': 'INITIALIZED_WITHOUT_CHECKPOINT', 'profile': report['profile'],
                   'state_root': str(state), 'seed_checkpoint_required': True,
                   'automatic_restore': False, 'runtime_sources': pins}
        (state / 'initialization.json').write_text(json.dumps(receipt, indent=2) + '\n')
        (state / 'initialization.json').chmod(0o600)
        (state / 'OWNER').write_text(OWNER)
        (state / 'OWNER').chmod(0o600)
        initialized = True
        return receipt
    finally:
        if not initialized:
            # Only this newly and exclusively created directory is removed.
            shutil.rmtree(state)


def require_current_toolkit(metadata):
    """The packaged launcher must not run checkpoint operations with stale code."""
    try:
        verify_sources(STATE, metadata)
    except (BootstrapError, OSError) as error:
        raise BootstrapError(
            'The initialized native toolkit differs from this package. '
            'Keep the instance and its checkpoint chain; follow the native upgrade '
            'procedure in docs/administrators/ARCHITECTURE.md before save, verify or restore.'
        ) from error


def frontend():
    require(os.geteuid() == 0, 'Operational commands require root on the host, outside tmux')
    require(STATE.is_dir(), 'State is not initialized; see arch-m2m native init --help')
    require(STATE.resolve(strict=True) == STATE and (STATE / 'OWNER').read_text() == OWNER,
            'Recovery state is not initialized or its ownership marker differs')
    for directory in [STATE, STATE / 'bin']:
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'State directories must be root-owned and not writable by group/others')
    path = STATE / 'bin/arch-m2m'
    mode = regular_file(path)
    require(path.stat().st_uid == 0 and not mode & 0o022,
            'State frontend must be root-owned and not writable by group/others')
    return path
