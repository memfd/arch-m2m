#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Create a reproducible source archive from an explicit source allowlist."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[1]
DIRECTORIES = ('src', 'profiles', 'patches', 'licenses', 'docs', 'man', 'tests',
               'scripts', 'packaging', '.github')
TOPLEVEL = ('Makefile', 'VERSION', 'LICENSE', 'README.md', 'README-ru.md',
            'CHANGELOG.md', 'CHANGELOG-ru.md', 'CONTRIBUTING.md', 'CONTRIBUTING-ru.md',
            'SECURITY.md', 'SECURITY-ru.md', '.gitignore', '.gitattributes')
FORBIDDEN_COMPONENTS = {'__pycache__', '.git', '.pytest_cache', '.venv', 'node_modules'}


def sources():
    selected = []
    for name in TOPLEVEL:
        path = ROOT / name
        if path.is_symlink():
            raise ValueError('Source symlinks are not allowed: ' + name)
        if path.is_file():
            selected.append(path)
    for folder in DIRECTORIES:
        if (ROOT / folder).is_symlink():
            raise ValueError('Source symlinks are not allowed: ' + folder)
        for path in (ROOT / folder).rglob('*'):
            if any(part in FORBIDDEN_COMPONENTS for part in path.relative_to(ROOT).parts):
                continue
            if path.is_symlink():
                raise ValueError('Source symlinks are not allowed: ' + str(path.relative_to(ROOT)))
            if path.is_file():
                relative = path.relative_to(ROOT)
                if (path.suffix in {'.img', '.log', '.pyc', '.pem', '.key', '.gz', '.zst', '.zip',
                                    '.so', '.o', '.a', '.bin', '.core', '.dump'}
                        or '.private' in path.name or path.name.startswith('id_rsa')
                        or path.name.startswith('id_ed25519')):
                    raise ValueError('Non-source/private artifact in source tree: ' + str(relative))
                with path.open('rb') as stream:
                    if stream.read(4).startswith((b'\x7fELF', b'MZ')):
                        raise ValueError('Binary payload in source tree: ' + str(relative))
                selected.append(path)
    return sorted(set(selected), key=lambda p: p.relative_to(ROOT).as_posix())


def make_archive(output_dir):
    version = (ROOT / 'VERSION').read_text().strip()
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+(?:[a-z0-9.]*)', version):
        raise ValueError('Invalid VERSION')
    epoch = int(os.environ.get('SOURCE_DATE_EPOCH', '0'))
    if epoch < 0:
        raise ValueError('SOURCE_DATE_EPOCH must not be negative')
    top = 'arch-m2m-' + version
    output_dir.mkdir(parents=True, exist_ok=True)
    archive = output_dir / (top + '.tar.gz')
    temporary = archive.with_name(archive.name + '.new')
    files = sources()
    with temporary.open('wb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=epoch) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as package:
            directory = tarfile.TarInfo(top)
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            directory.mtime = epoch
            directory.uid = directory.gid = 0
            directory.uname = directory.gname = 'root'
            package.addfile(directory)
            for source in files:
                data = source.read_bytes()
                name = top + '/' + source.relative_to(ROOT).as_posix()
                member = tarfile.TarInfo(name)
                member.size = len(data)
                member.mode = 0o755 if source.stat().st_mode & 0o111 else 0o644
                member.uid = member.gid = 0
                member.uname = member.gname = 'root'
                member.mtime = epoch
                package.addfile(member, io.BytesIO(data))
    temporary.replace(archive)
    with archive.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    archive.with_name(archive.name + '.sha256').write_text(digest + '  ' + archive.name + '\n')
    return {'status': 'SOURCE_ARCHIVE_CREATED', 'archive': str(archive), 'version': version,
            'files': len(files), 'bytes': archive.stat().st_size, 'sha256': digest,
            'source_date_epoch': epoch}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'dist')
    args = parser.parse_args()
    print(json.dumps(make_archive(args.output_dir)))
