"""One reviewed membership and content policy for source checks, tarballs and AUR."""
from pathlib import Path
import os
import re
import stat
import subprocess

INVENTORY = 'SOURCE-FILES'
# Only disposable outputs are pruned. All their contents are excluded from a release.
TOPLEVEL_OUTPUTS = {'.git', 'build', 'dist', '.venv', '.pytest_cache', '.ruff_cache'}
FORBIDDEN_NAMES = {'.env', '.bash_history', 'native-usage.log', 'owner.json', 'manifest.private.json'}
FORBIDDEN_SUFFIXES = {'.img', '.log', '.pyc', '.pkg', '.pem', '.key', '.gz', '.zst', '.zip',
                      '.so', '.o', '.a', '.bin', '.core', '.dump'}
PRIVATE_KEY = re.compile(rb'(?m)^-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----$')


def validate_name(name):
    path = Path(name)
    if (not name or path.is_absolute() or path.as_posix() != name or '..' in path.parts
            or not path.parts or any(ord(c) < 32 for c in name) or '\\' in name):
        raise ValueError('Invalid release source name: ' + name)
    if (path.parts[0] in TOPLEVEL_OUTPUTS or '__pycache__' in path.parts
            or any(part.startswith('.env.') or part in FORBIDDEN_NAMES for part in path.parts)
            or '.private' in path.name or path.suffix in FORBIDDEN_SUFFIXES
            or path.name.startswith(('id_rsa', 'id_ed25519'))):
        raise ValueError('Recovery/private payload filename: ' + name)


def validate_release_bytes(name, data, members):
    """Check exactly the bytes subsequently written to the archive."""
    if name.startswith('docs/wiki/assets/') and name.endswith('.png'):
        if (str(Path(name).with_suffix('.dot')) not in members or len(data) > 2*1024*1024
                or not data.startswith(bytes.fromhex('89504e470d0a1a0a0000000d49484452'))
                or not data.endswith(bytes.fromhex('0000000049454e44ae426082'))):
            raise ValueError('Expected a PNG diagram and its Graphviz source: ' + name)
        return
    if data.startswith((b'\x7fELF', b'MZ')) or b'\0' in data:
        raise ValueError('Binary payload is not a source file: ' + name)
    if PRIVATE_KEY.search(data):
        raise ValueError('Private key payload: ' + name)
    if b'/workspace/' + b'current_work_dump' in data:
        raise ValueError('Private workspace path: ' + name)


def release_members(root):
    """Require exact set equality, including ignored/untracked private files."""
    root = Path(root).resolve(strict=True)
    actual = set()
    def fail(error):
        raise error
    for directory, dirs, names in os.walk(root, onerror=fail, followlinks=False):
        here = Path(directory)
        if here == root:
            dirs[:] = [d for d in dirs if d not in TOPLEVEL_OUTPUTS]
            # A linked Git worktree has a .git file instead of a directory.
            names = [n for n in names if n != '.git']
        dirs[:] = [d for d in dirs if d != '__pycache__']
        for entry in [*dirs, *names]:
            path = here / entry
            if path.is_symlink():
                raise ValueError('Source symlink needs explicit review: ' + str(path.relative_to(root)))
        for name in names:
            path = here / name
            relative = path.relative_to(root).as_posix()
            validate_name(relative)
            if not stat.S_ISREG(path.stat().st_mode):
                raise ValueError('Expected a regular release source file: ' + relative)
            actual.add(relative)
    if INVENTORY not in actual:
        raise ValueError('Missing release membership file ' + INVENTORY)
    inventory = (root / INVENTORY).read_text(encoding='utf-8').splitlines()
    if inventory != sorted(set(inventory)) or INVENTORY not in inventory:
        raise ValueError(INVENTORY + ' must list unique sorted paths, including itself')
    for name in inventory:
        validate_name(name)
    members = set(inventory)
    if actual != members:
        raise ValueError('Release membership differs: ' + ', '.join(sorted(actual ^ members)))
    if os.path.lexists(root / '.git'):
        result = subprocess.run(['git', '-c', 'safe.directory=' + str(root), '-C', str(root),
                                 'ls-files', '--cached', '-z'], capture_output=True, check=True)
        tracked = set(result.stdout.decode('utf-8').split('\0')[:-1])
        if tracked != members:
            raise ValueError('Git index differs from ' + INVENTORY + ': ' + ', '.join(sorted(tracked ^ members)))
    return inventory


def release_tree(root):
    """Capture the reviewed bytes once so checks and packaging cannot drift."""
    root = Path(root)
    names = release_members(root)
    tree = {}
    for name in names:
        path = root / name
        mode = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(path, mode), 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or path.resolve(strict=True) != path.absolute():
                raise ValueError('Changed release source file: ' + name)
            data = stream.read()
        validate_release_bytes(name, data, names)
        tree[name] = (data, 0o755 if info.st_mode & 0o111 else 0o644)
    if tree[INVENTORY][0].decode('utf-8').splitlines() != names:
        raise ValueError(INVENTORY + ' changed during release selection')
    return tree
