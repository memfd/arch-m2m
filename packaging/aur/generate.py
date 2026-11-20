#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate local makepkg metadata or an AUR submission with real release URLs."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import tarfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = 'arch-m2m'
DESCRIPTION = 'Migrate tmux, Bash and nano process state between x86-64 Arch systems'
LICENSES = ['MIT', 'GPL-2.0-only', 'ISC']
DEPENDS = ['python>=3.11', 'bash', 'tmux', 'nano', 'readline', 'glibc', 'systemd', 'util-linux', 'coreutils']
OPTDEPENDS = ['gcc: compile native semantic constructor and adapter helpers',
              'gdb: hydrate fresh semantic targets using qualified native ABI profiles']


def https_url(value):
    if not value or any(ord(c) < 32 or c.isspace() for c in value):
        raise ValueError('A real HTTPS URL is required')
    parsed = urlsplit(value)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Release URLs must use HTTPS without credentials')
    lowered = value.lower()
    if (parsed.hostname in {'localhost', 'example.com', 'example.org', 'example.net'}
            or parsed.hostname.endswith(('.invalid', '.example', '.test'))
            or any(token in lowered for token in ['replace_me', 'yourname', 'your-org', '<', '>'])):
        raise ValueError('Placeholder URLs are not submission metadata')
    return value


def generate(archive, output_dir, *, local=False, source_url=None, project_url=None, maintainer=None):
    version = (ROOT / 'VERSION').read_text().strip()
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+(?:[a-z0-9.]*)', version):
        raise ValueError('Invalid VERSION')
    expected = f'{PACKAGE}-{version}.tar.gz'
    archive = archive.resolve(strict=True)
    if archive.name != expected or not archive.is_file():
        raise ValueError('Expected source archive named ' + expected)
    with archive.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    with tarfile.open(archive, 'r:gz') as source:
        expected_prefix = f'{PACKAGE}-{version}/'
        for member in source.getmembers():
            if not (member.name == expected_prefix[:-1] or member.name.startswith(expected_prefix)):
                raise ValueError('Unexpected source archive root')
            if Path(member.name).is_absolute() or '..' in Path(member.name).parts or member.issym() or member.islnk():
                raise ValueError('Unsafe source archive member')
        if source.extractfile(expected_prefix + 'VERSION').read().decode().strip() != version:
            raise ValueError('Source archive version differs')
    if local:
        if source_url or project_url or maintainer:
            raise ValueError('--local cannot be combined with release metadata')
        author = 'Local build only; not an AUR submission'
        source = expected
        url_line = '# Local recipe: no upstream URL has been declared.'
        public_url = None
    else:
        source_url = https_url(source_url)
        public_url = https_url(project_url)
        if (not maintainer or not maintainer.strip() or
                any(ord(c) < 32 for c in maintainer) or len(maintainer) > 200):
            raise ValueError('A one-line real maintainer name/contact is required')
        author = maintainer.strip()
        source = expected + '::' + source_url
        url_line = 'url=' + shlex.quote(public_url)
    template = (ROOT / 'packaging/aur/PKGBUILD.in').read_text()
    values = {'@MAINTAINER@': author, '@VERSION@': version, '@URL_LINE@': url_line,
              '@SOURCE@': shlex.quote(source), '@SHA256@': digest}
    for token, value in values.items():
        template = template.replace(token, value)
    if not local and (output_dir / 'LOCAL_BUILD_ONLY').exists():
        raise ValueError('Use a different directory for release metadata')
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / 'PKGBUILD').write_text(template)
    # Field order matches makepkg --printsrcinfo for the directives above.
    srcinfo = [f'pkgbase = {PACKAGE}', f'\tpkgdesc = {DESCRIPTION}',
               f'\tpkgver = {version}', '\tpkgrel = 1']
    if public_url:
        srcinfo.append('\turl = ' + public_url)
    srcinfo += ['\tarch = x86_64']
    srcinfo += ['\tlicense = ' + name for name in LICENSES]
    srcinfo += ['\tdepends = ' + name for name in DEPENDS]
    srcinfo += ['\toptdepends = ' + name for name in OPTDEPENDS]
    srcinfo += ['\tsource = ' + source, '\tsha256sums = ' + digest, '', 'pkgname = ' + PACKAGE]
    (output_dir / '.SRCINFO').write_text('\n'.join(srcinfo) + '\n')
    shutil.copyfile(ROOT / 'LICENSE', output_dir / 'LICENSE')
    if local:
        target = output_dir / expected
        if target.resolve() != archive:
            shutil.copyfile(archive, target)
        (output_dir / 'LOCAL_BUILD_ONLY').write_text(
            'This directory is for local makepkg/CI only. Do not upload its source archive to AUR.\n'
            'Use aur-release with actual release and project URLs before preparing an AUR submission.\n')
    return {'status': 'LOCAL_RECIPE_READY' if local else 'AUR_METADATA_GENERATED',
            'output_dir': str(output_dir), 'version': version, 'sha256': digest,
            'published': False, 'source_url_availability_checked': False,
            'native_makepkg_srcinfo_check_required': True}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--local', action='store_true')
    parser.add_argument('--source-url')
    parser.add_argument('--project-url')
    parser.add_argument('--maintainer')
    args = parser.parse_args()
    try:
        report = generate(args.archive, args.output_dir, local=args.local,
                          source_url=args.source_url, project_url=args.project_url,
                          maintainer=args.maintainer)
    except (ValueError, OSError, KeyError, tarfile.TarError) as error:
        parser.error(str(error))
    print(json.dumps(report))
