"""MIT-licensed package bootstrap; never updates an existing recovery runtime."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import sys

STATE = Path('/srv/arch-m2m/native')
OWNER = 'arch-m2m-native-runtime-v1\n'
PROFILE = 'arch-x86_64-20261116.json'
CRIU_PROFILE = 'criu-116e56b-fds64-earlyctty.json'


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
    result = json.loads((metadata / 'profiles' / name).read_text())
    require(result.get('schema') == 1, 'Unsupported package profile schema')
    return result


def regular_file(path):
    mode = path.lstat().st_mode
    require(stat.S_ISREG(mode), 'Expected a regular file: ' + str(path))
    return mode


def checked_relative(value):
    path = Path(value)
    require(not path.is_absolute() and path.parts and '..' not in path.parts,
            'Unsafe relative path in package profile')
    return path


def verify_criu(root, profile):
    """Compare against shipped pins, not hashes supplied by an arbitrary bundle."""
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
            'CRIU directory must be absolute and have no symlinked ancestors')
    expected_files = profile['files']
    expected_links = profile['symlinks']
    require('bin/criu' in expected_files and 'runtime-manifest.json' in expected_files,
            'Incomplete shipped CRIU profile')
    actual = set()
    for directory, subdirs, names in os.walk(root, followlinks=False):
        for name in subdirs + names:
            path = Path(directory) / name
            if path.is_symlink() or not path.is_dir():
                actual.add(str(path.relative_to(root)))
    require(actual == set(expected_files) | set(expected_links),
            'CRIU closure membership differs from the validated profile')
    for name, entry in expected_files.items():
        path = root / checked_relative(name)
        require(path.parent.resolve(strict=True).is_relative_to(root),
                'CRIU file escapes its closure')
        mode = regular_file(path)
        require(stat.S_IMODE(mode) == entry['mode'] and path.stat().st_size == entry['bytes'],
                'CRIU file size/mode differs: ' + name)
        require(sha(path) == entry['sha256'], 'CRIU file hash differs: ' + name)
    for name, target in expected_links.items():
        path = root / checked_relative(name)
        require(path.is_symlink() and os.readlink(path) == target,
                'CRIU library alias differs: ' + name)
        resolved = path.resolve(strict=True)
        require(resolved.is_relative_to(root) and str(resolved.relative_to(root)) in expected_files,
                'CRIU alias must resolve to a verified internal file')
    require(sha(root / 'bin/criu') == profile['binary_sha256'], 'CRIU binary pin differs')
    interpreter = profile['interpreter']
    require(sha(interpreter['path']) == interpreter['sha256'],
            'Installed ELF interpreter differs from the validated CRIU profile')
    return {'status': 'PINNED_CRIU_CLOSURE_MATCH', 'files': len(expected_files),
            'symlinks': len(expected_links)}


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
        for name in ['runtime', 'bin', 'checkpoints', 'instances', 'verifications']:
            (state / name).mkdir(mode=0o700)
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
