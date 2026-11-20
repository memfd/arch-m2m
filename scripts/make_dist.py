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
import tempfile
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_repository import check_tree
from source_policy import release_members, release_tree

ROOT = Path(__file__).resolve().parents[1]


def sources():
    return [ROOT / name for name in release_members(ROOT)]


def make_archive(output_dir):
    tree = release_tree(ROOT)
    check_tree(tree)
    version = tree['VERSION'][0].decode().strip()
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+(?:[a-z0-9.]*)', version):
        raise ValueError('Invalid VERSION')
    epoch = int(os.environ.get('SOURCE_DATE_EPOCH', '0'))
    if epoch < 0:
        raise ValueError('SOURCE_DATE_EPOCH must not be negative')
    top = 'arch-m2m-' + version
    output_dir.mkdir(parents=True, exist_ok=True)
    archive = output_dir / (top + '.tar.gz')
    temporary = tempfile.NamedTemporaryFile(dir=output_dir, prefix='.source-', delete=False)
    try:
        with temporary as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=epoch) as compressed:
            with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as package:
                directory = tarfile.TarInfo(top)
                directory.type = tarfile.DIRTYPE
                directory.mode = 0o755
                directory.mtime = epoch
                directory.uid = directory.gid = 0
                directory.uname = directory.gname = 'root'
                package.addfile(directory)
                for name, (data, mode) in tree.items():
                    member = tarfile.TarInfo(top + '/' + name)
                    member.size = len(data)
                    member.mode = mode
                    member.uid = member.gid = 0
                    member.uname = member.gname = 'root'
                    member.mtime = epoch
                    package.addfile(member, io.BytesIO(data))
        os.chmod(temporary.name, 0o644)
        os.replace(temporary.name, archive)
    finally:
        Path(temporary.name).unlink(missing_ok=True)
    with archive.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    archive.with_name(archive.name + '.sha256').write_text(digest + '  ' + archive.name + '\n')
    return {'status': 'SOURCE_ARCHIVE_CREATED', 'archive': str(archive), 'version': version,
            'files': len(tree), 'bytes': archive.stat().st_size, 'sha256': digest,
            'source_date_epoch': epoch}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'dist')
    args = parser.parse_args()
    print(json.dumps(make_archive(args.output_dir)))
