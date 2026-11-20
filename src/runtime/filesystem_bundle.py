"""Inventory and copy the selected filesystem objects of an owned native tree."""
import hashlib
import os
from pathlib import Path
import shutil
import stat

INVENTORY_VERSION = 2


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def selected(root):
    paths = ['fs']
    for relative in ('nano/configs', 'nano/file-expected.private.json', 'nano/prepare-report.private.json'):
        if (root / relative).exists():
            paths.append(relative)
    return paths


def entries(root, paths):
    """Enumerate without following symlinks; a selection must be disjoint."""
    seen = set()
    for value in paths:
        relative = Path(value)
        if not relative.parts or relative.is_absolute() or '..' in relative.parts:
            raise ValueError('Invalid filesystem selection: ' + str(relative))
        top = root / relative
        if top.resolve(strict=True) != top:
            raise ValueError('Symlink in selected root: ' + str(relative))
        stack = [top]
        while stack:
            path = stack.pop()
            key = str(path.relative_to(root))
            if key in seen:
                raise ValueError('Overlapping filesystem selections: ' + key)
            seen.add(key)
            info = path.lstat()
            yield key, info
            if stat.S_ISDIR(info.st_mode):
                stack.extend(sorted(path.iterdir(), reverse=True))


def inventory(root, paths, *, version=INVENTORY_VERSION):
    if type(version) is not int or version not in (1, INVENTORY_VERSION):
        raise ValueError('Unsupported native filesystem inventory version')
    root = Path(root).absolute()
    links = {}
    result = {}
    for key, info in entries(root, paths):
        path = root / key
        item = {'mode': info.st_mode, 'uid': info.st_uid, 'gid': info.st_gid}
        if stat.S_ISDIR(info.st_mode):
            item['kind'] = 'directory'
            item['mtime_ns'] = info.st_mtime_ns
        elif stat.S_ISLNK(info.st_mode):
            if info.st_nlink != 1:
                raise ValueError('Hardlinked symbolic link is unsupported: ' + key)
            item.update(kind='symlink', target=os.readlink(path), mtime_ns=info.st_mtime_ns)
        elif stat.S_ISREG(info.st_mode):
            item.update(kind='regular', bytes=info.st_size, sha256=sha(path), mtime_ns=info.st_mtime_ns)
            if info.st_nlink > 1:
                names, count = links.setdefault((info.st_dev, info.st_ino), ([], info.st_nlink))
                if info.st_nlink != count:
                    raise ValueError('Hardlink group changed during inventory')
                names.append(key)
        else:
            raise ValueError('Unsupported live IPC/device in compact filesystem bundle: ' + key)
        result[key] = item
    for names, count in links.values():
        if len(names) != count:
            raise ValueError('Hardlink extends outside the selected tree: ' + min(names))
        # Logical paths, not physical inode numbers, survive a transfer.
        leader = min(names)
        for name in names:
            result[name]['hardlink_group'] = leader
    return in_version(result, version)


def in_version(current, version):
    if version == INVENTORY_VERSION:
        return current
    if version != 1:
        raise ValueError('Unsupported native filesystem inventory version')
    # Old captures flattened hardlinks and did not record directory mtimes.
    if any('hardlink_group' in row for row in current.values()):
        raise ValueError('Historical inventory does not attest hardlinks')
    return {name: ({k: v for k, v in row.items() if k != 'mtime_ns'}
                   if row['kind'] == 'directory' else row) for name, row in current.items()}


def restore_metadata(src, dst, entry):
    # chown may clear setuid/setgid bits, so restore the mode afterwards.
    current = dst.lstat()
    if (current.st_uid, current.st_gid) != (entry['uid'], entry['gid']):
        os.chown(dst, entry['uid'], entry['gid'], follow_symlinks=False)
    shutil.copystat(src, dst, follow_symlinks=False)


def copy(root, dest, paths, *, expected=None, version=INVENTORY_VERSION):
    """Copy to new names, preserving metadata and aliasing within the selection."""
    root, dest = Path(root).absolute(), Path(dest).absolute()
    paths = tuple(paths)
    before = inventory(root, paths)
    if expected is not None and in_version(before, version) != expected:
        raise ValueError('Filesystem source differs from the saved inventory')
    if dest.resolve(strict=False) != dest:
        raise ValueError('Filesystem destination contains a symlinked component')
    dest.mkdir(mode=0o700, exist_ok=True)
    if any(os.path.lexists(dest / name) for name in paths):
        raise ValueError('Filesystem destination must be canonical with new entries')
    directories = []
    first_link = {}
    for key, entry in sorted(before.items()):
        src, dst = root / key, dest / key
        if dst.parent.resolve(strict=False) != dst.parent:
            raise ValueError('Filesystem destination has a symlinked ancestor')
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if entry['kind'] == 'directory':
            dst.mkdir(mode=0o700)
            directories.append(key)
        elif entry['kind'] == 'symlink':
            dst.symlink_to(entry['target'])
            restore_metadata(src, dst, entry)
        else:
            group = entry.get('hardlink_group')
            if group in first_link:
                os.link(first_link[group], dst, follow_symlinks=False)
            else:
                with src.open('rb') as inp, dst.open('xb') as out:
                    shutil.copyfileobj(inp, out)
                restore_metadata(src, dst, entry)
                if group is not None:
                    first_link[group] = dst
    # Child creation changes parent mtimes; apply directory metadata last.
    for key in reversed(directories):
        restore_metadata(root / key, dest / key, before[key])
    if inventory(root, paths) != before or inventory(dest, paths) != before:
        raise ValueError('Compact filesystem copy differs from source')
    return before
