"""Exact native code/data backing-file profile for the current application tree."""
import base64,hashlib,json,os,stat
from pathlib import Path

def digest(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def capture(pids):
    files={};by_pid={};anonymous_exec=[]
    for pid in pids:
        names=set()
        for line in Path('/proc/%d/maps'%pid).read_text().splitlines():
            words=line.split(maxsplit=5);permissions=words[1]
            if len(words)<6:
                if 'x' in permissions:anonymous_exec.append({'pid':pid,'range':words[0]})
                continue
            path=words[5]
            if path.startswith('['):
                assert 'x' not in permissions or path in ['[vdso]','[vsyscall]'];continue
            assert path.startswith('/') and not path.endswith(' (deleted)'), 'Unexpected non-file/deleted mapping'
            assert path.startswith('/usr/') or path=='/etc/ld.so.cache','Unexpected application mapped file: '+path
            names.add(path)
            if path in files:continue
            s=os.stat(path);assert stat.S_ISREG(s.st_mode)
            with open(path,'rb') as f:is_elf=f.read(4)==b'\x7fELF'
            assert not is_elf or path.startswith('/usr/'),'Application code must be from host Arch /usr'
            files[path]={'path':path,'type':stat.S_IFMT(s.st_mode),'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid,'bytes':s.st_size,'sha256':digest(path),'elf':is_elf}
        by_pid[str(pid)]=sorted(names)
    assert not anonymous_exec,'Anonymous executable mappings remain'
    return {'schema':'arch-m2m-native-application-file-profile-v1','files':files,'by_pid':by_pid,'anonymous_executable_mappings':anonymous_exec,'all_code_under_usr':True}


# The same verifier runs during package bootstrap and inside the independently
# pinned native toolkit. The profile is software supplied by the package.
CRIU_PROFILE = 'criu-116e56b-fds64-earlyctty.json'
CRIU_PROFILE_SHA256 = 'ff415eec210992cb5b469ef9e0c218110716a01d4963db9d29ed8f0644d3f932'


class ClosureError(RuntimeError):
    pass


def criu_check(condition, message):
    if not condition:
        raise ClosureError(message)


def read_criu_profile(path):
    path = Path(path)
    criu_check(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode),
               'Expected a canonical regular CRIU package profile')
    raw = path.read_bytes()
    criu_check(hashlib.sha256(raw).hexdigest() == CRIU_PROFILE_SHA256,
               'CRIU package profile hash differs from the trusted toolkit')
    return json.loads(raw)


def verify_pinned_criu(root):
    # Source checkout: src/runtime -> profiles/. Installed package or
    # initialized native state: runtime/ and profiles/ are siblings.
    library = Path(__file__).resolve().parent.parent
    profile = library / 'profiles' / CRIU_PROFILE
    if library.name == 'src' and not profile.exists():
        profile = library.parent / 'profiles' / CRIU_PROFILE
    return check_criu_closure(root, read_criu_profile(profile))


def check_criu_closure(root, profile):
    """Check exact files, directory tree, aliases, interpreter and modes."""
    root = Path(root)
    criu_check(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
               'CRIU directory must be absolute and have no symlinked ancestors')
    files = profile['files']
    links = profile['symlinks']
    criu_check('bin/criu' in files and 'runtime-manifest.json' in files,
               'Incomplete shipped CRIU profile')
    names = set(files) | set(links)
    dirs = set()
    for name in names:
        relative = Path(name)
        criu_check(relative.parts and not relative.is_absolute() and '..' not in relative.parts
                   and relative.as_posix() == name, 'Unsafe relative path in package profile')
        dirs.update(p.as_posix() for p in relative.parents if p.parts)
    actual = set()
    def fail(error):
        raise error
    for directory, subdirs, entries in os.walk(root, followlinks=False, onerror=fail):
        actual.update((Path(directory) / name).relative_to(root).as_posix() for name in subdirs + entries)
    criu_check(actual == names | dirs, 'CRIU closure membership differs from the validated profile')
    for name in dirs:
        criu_check(stat.S_ISDIR((root / name).lstat().st_mode), 'Unexpected CRIU directory alias: ' + name)
    for name, entry in files.items():
        path = root / name
        info = path.lstat()
        criu_check(stat.S_ISREG(info.st_mode), 'Expected a regular file: ' + name)
        criu_check(stat.S_IMODE(info.st_mode) == entry['mode'] and info.st_size == entry['bytes'],
                   'CRIU file size/mode differs: ' + name)
        criu_check(digest(path) == entry['sha256'], 'CRIU file hash differs: ' + name)
    for name, target in links.items():
        path = root / name
        criu_check(path.is_symlink() and os.readlink(path) == target, 'CRIU library alias differs: ' + name)
        resolved = path.resolve(strict=True)
        criu_check(resolved.is_relative_to(root) and resolved.relative_to(root).as_posix() in files,
                   'CRIU alias must resolve to a verified internal file')
    criu_check(files['bin/criu']['sha256'] == profile['binary_sha256'], 'CRIU binary pin differs')
    interpreter = profile['interpreter']
    criu_check(digest(interpreter['path']) == interpreter['sha256'], 'Installed ELF interpreter differs')
    return {'status': 'PINNED_CRIU_CLOSURE_MATCH', 'files': len(files), 'symlinks': len(links)}
