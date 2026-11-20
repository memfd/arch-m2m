"""Publish a verified semantic bundle privately and durably on Linux."""
import ctypes
import os
from pathlib import Path
import shutil
import stat
import tempfile

from .codec import require
from .errors import SemanticError


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def prepare_parent(parent):
    """Protect the names used for staging; a sticky shared directory is safe."""
    for path in reversed((parent, *parent.parents)):
        try:
            info = path.lstat()
        except FileNotFoundError:
            path.mkdir(mode=0o700, exist_ok=True)
            sync_directory(path.parent)
            info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.geteuid())
                and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
                'Output ancestry must protect private staging names: ' + str(path))


def copy_bundle_tree(source, target):
    for entry in source.iterdir():
        destination = target / entry.name
        mode = entry.lstat().st_mode
        if stat.S_ISDIR(mode):
            destination.mkdir(mode=0o700)
            copy_bundle_tree(entry, destination)
        else:
            require(stat.S_ISREG(mode), 'Unexpected entry in verified semantic bundle')
            descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'wb') as output, entry.open('rb') as original:
                shutil.copyfileobj(original, output)
                output.flush()
                os.fsync(output.fileno())
    sync_directory(target)


def rename_new(source, destination):
    """Commit without replacing even an empty directory created by another writer."""
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError as error:
        raise SemanticError('Publishing a semantic bundle requires renameat2') from error
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    # AT_FDCWD and RENAME_NOREPLACE from the Linux renameat2 ABI.
    if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(destination))


def publish_bundle(source, output, verify):
    """Copy across filesystems using a private staging directory beside output."""
    source, output = Path(source), Path(output)
    require(output.is_absolute() and output.resolve(strict=False) == output and not os.path.lexists(output),
            'Output must be a new canonical directory')
    prepare_parent(output.parent)
    pending = Path(tempfile.mkdtemp(prefix='.arch-m2m-capture-', dir=output.parent))
    try:
        copy_bundle_tree(source, pending)
        verification = verify(pending)
        rename_new(pending, output)
    except BaseException:
        if pending.exists():
            shutil.rmtree(pending)
        raise
    # A failure after the atomic commit must never remove the verified output.
    try:
        sync_directory(output.parent)
    except OSError as error:
        raise SemanticError(f'Bundle published at {output}; directory sync failed, durability is unconfirmed') from error
    return verification
