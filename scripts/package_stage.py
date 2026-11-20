#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify and stage the package without touching managed state."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = 'arch-m2m'
MANPAGES = ('arch-m2m-native.8', 'arch-m2m.8', 'arch-m2m.7', 'arch-m2m-profile.5')
SEMANTIC_TEST_ONLY = {'adapters/nano/live_probe.py', 'adapters/nano/probe_import.py'}


def semantic_sources():
    """Explicit runtime source types; private probes and generated files stay out."""
    base = ROOT / 'src/semantic'
    if base.is_symlink() or not base.is_dir():
        raise ValueError('Semantic source directory is absent or symlinked')
    for source in sorted(base.rglob('*')):
        relative = source.relative_to(base)
        if '__pycache__' in relative.parts:
            continue
        if source.is_symlink():
            raise ValueError('Semantic source symlink: ' + str(relative))
        if not source.is_file():
            continue
        if relative.as_posix() in SEMANTIC_TEST_ONLY or source.suffix == '.md':
            continue
        if source.suffix not in {'.py', '.json', '.c', '.h'} or '.private' in source.name:
            raise ValueError('Non-source semantic package payload: ' + str(relative))
        yield source, relative


def verify():
    version = (ROOT / 'VERSION').read_text().strip()
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+(?:[a-z0-9.]*)', version):
        raise ValueError('VERSION must be a plain release version')
    profile = json.loads((ROOT / 'profiles/runtime-sources.sha256.json').read_text())
    actual = {p.name for p in (ROOT / 'src/runtime').iterdir() if p.is_file()}
    if actual != set(profile['toolkit_files']):
        raise ValueError('Runtime source membership differs from the validated profile')
    for name, expected in profile['toolkit_files'].items():
        path = ROOT / 'src/runtime' / name
        if '/' in name or path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError('Validated runtime source differs: ' + name)
    for path in (ROOT / 'src').rglob('*.py'):
        ast.parse(path.read_bytes(), filename=str(path))
    for path in (ROOT / 'profiles').glob('*.json'):
        json.loads(path.read_text())
    for path, _ in semantic_sources():
        if path.suffix == '.json':
            json.loads(path.read_text())
    for relative in ['LICENSE', 'licenses/CRIU-COPYING', 'src/frontends/arch-m2m',
                     'src/frontends/arch-m2m-control']:
        path = ROOT / relative
        if not path.is_file() or path.is_symlink():
            raise ValueError('Required source is absent or symlinked: ' + relative)
    return version


def install(destdir, prefix):
    verify()
    prefix_path = Path(prefix)
    if not prefix_path.is_absolute() or '..' in prefix_path.parts:
        raise ValueError('PREFIX must be an absolute path without parent traversal')
    if destdir and not Path(destdir).is_absolute():
        raise ValueError('DESTDIR must be absolute when supplied')
    stage = Path(destdir or '/')
    target = stage / str(prefix_path).lstrip('/')
    lib = target / 'lib' / PACKAGE
    paths = []

    def put(source, destination, mode=0o644):
        if not source.is_file() or source.is_symlink():
            raise ValueError('Required package source absent/symlinked: ' + str(source))
        if destination.is_symlink():
            raise ValueError('Refusing symlink package destination: ' + str(destination))
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        destination.chmod(mode)
        paths.append(destination)

    for folder in ['runtime', 'frontends', 'launcher']:
        sources = [p for p in sorted((ROOT / 'src' / folder).glob('*')) if p.is_file()]
        if not sources:
            raise ValueError('Package source directory is empty: ' + folder)
        for source in sources:
            mode = 0o755 if folder == 'frontends' or source.name == 'host_restore_hook.py' else 0o644
            put(source, lib / folder / source.name, mode)
    for source, relative in semantic_sources():
        put(source, lib / 'semantic' / relative)
    put(ROOT / 'VERSION', lib / 'VERSION')
    for source in sorted((ROOT / 'profiles').glob('*.json')):
        put(source, lib / 'profiles' / source.name)
    binary = target / 'bin/arch-m2m'
    binary.parent.mkdir(parents=True, exist_ok=True)
    if binary.is_symlink():
        raise ValueError('Refusing symlink package entrypoint')
    entrypoint = str(prefix_path / 'lib' / PACKAGE / 'launcher/entrypoint.py')
    binary.write_text('#!/bin/sh\nexec /usr/bin/python3 -I ' + shlex.quote(entrypoint) + ' "$@"\n')
    binary.chmod(0o755)
    paths.append(binary)
    for name in MANPAGES:
        put(ROOT / 'man' / name, target / 'share/man' / ('man' + name[-1]) / name)
    documentation = target / 'share/doc' / PACKAGE
    for source in sorted(ROOT.glob('*.md')):
        put(source, documentation / source.name)
    for source in sorted((ROOT / 'packaging/aur').glob('*.md')):
        put(source, documentation / 'packaging/aur' / source.name)
    for source in sorted((ROOT / 'docs').rglob('*')):
        if source.is_file():
            put(source, documentation / 'docs' / source.relative_to(ROOT / 'docs'))
    for source in sorted((ROOT / 'patches/criu').iterdir()):
        if source.is_file() and source.suffix in {'.patch', '.md'}:
            put(source, documentation / 'patches/criu' / source.name)
    for source in [ROOT / 'LICENSE', *sorted((ROOT / 'licenses').iterdir())]:
        if not source.is_file():
            continue
        put(source, target / 'share/licenses' / PACKAGE / source.name)
    return stage, paths


def check_install():
    with tempfile.TemporaryDirectory(prefix='arch-m2m-package-') as temporary:
        stage, files = install(temporary, '/usr')
        relative = [str(p.relative_to(stage)) for p in files]
        if not all(name.startswith('usr/') and not name.startswith('usr/local/') for name in relative):
            raise ValueError('Package payload escaped /usr')
        if (stage / 'srv').exists() or (stage / 'var').exists():
            raise ValueError('Package attempted to create mutable state')
        if (stage / 'usr/bin/arch-m2m').stat().st_mode & 0o777 != 0o755:
            raise ValueError('Launcher is not executable')
        profile = json.loads((ROOT / 'profiles/runtime-sources.sha256.json').read_text())
        for name, expected in profile['toolkit_files'].items():
            actual = stage / 'usr/lib' / PACKAGE / 'runtime' / name
            if hashlib.sha256(actual.read_bytes()).hexdigest() != expected:
                raise ValueError('Installation modified validated runtime bytes')
        print(json.dumps({'status': 'DESTDIR_INSTALL_PASS', 'files': len(files),
                          'state_directories_created': False, 'runtime_bytes_preserved': True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('verify')
    sub.add_parser('check-install')
    command = sub.add_parser('install')
    command.add_argument('--destdir', default='')
    command.add_argument('--prefix', default='/usr')
    args = parser.parse_args()
    if args.action == 'verify':
        print('Validated runtime source profile: ' + verify())
    elif args.action == 'check-install':
        check_install()
    else:
        _, files = install(args.destdir, args.prefix)
        print(json.dumps({'status': 'PACKAGE_STAGED', 'files': len(files)}))


if __name__ == '__main__':
    main()
