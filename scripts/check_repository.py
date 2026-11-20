#!/usr/bin/env python3
"""Check source integrity and accidental inclusion of recovery payloads.

This is a narrow repository policy check, not a general secret scanner.
It neither contacts a VM nor opens a live process or checkpoint.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

EXCLUDED = {'.git', '.venv', '__pycache__', 'build', 'dist', '.pytest_cache', '.ruff_cache'}
FORBIDDEN_NAMES = {'id_rsa', 'id_rsa_nopass', 'id_ed25519', '.bash_history',
                   'native-usage.log', 'owner.json', 'manifest.private.json'}
HASH = re.compile(r'[0-9a-f]{64}\Z')
PRIVATE_KEY = re.compile(rb'(?m)^-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----$')


def source_files(root: Path):
    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root)
        if any(part in EXCLUDED for part in relative.parts):
            continue
        if path.is_symlink():
            raise ValueError('Source symlink needs explicit review: ' + str(relative))
        if path.is_file():
            yield path


def check(root: Path) -> dict:
    files = list(source_files(root))
    python_count = 0
    for path in files:
        relative = path.relative_to(root)
        if (path.name in FORBIDDEN_NAMES or '.private' in path.name or
                path.suffix in {'.img', '.core', '.pyc', '.pkg', '.pem', '.key'}):
            raise ValueError('Recovery/private payload filename: ' + str(relative))
        data = path.read_bytes()
        # The wiki ships rendered figures beside their editable Graphviz sources.
        if relative.parent == Path('docs/wiki/assets') and path.suffix == '.png':
            if (not path.with_suffix('.dot').is_file() or len(data) > 2 * 1024 * 1024
                    or not data.startswith(bytes.fromhex('89504e470d0a1a0a0000000d49484452'))
                    or not data.endswith(bytes.fromhex('0000000049454e44ae426082'))):
                raise ValueError('Expected a PNG diagram and its Graphviz source: ' + str(relative))
            continue
        if data.startswith(b'\x7fELF') or b'\0' in data:
            raise ValueError('Binary payload is not a source file: ' + str(relative))
        if PRIVATE_KEY.search(data):
            raise ValueError('Private key payload: ' + str(relative))
        if b'/workspace/' + b'current_work_dump' in data:
            raise ValueError('Private workspace path: ' + str(relative))
        if path.suffix == '.py' or (path.parent.name == 'frontends' and path.name == 'arch-m2m'):
            ast.parse(data, filename=str(relative))
            python_count += 1
        if path.suffix == '.json':
            json.loads(data)
    profile = json.loads((root / 'profiles/runtime-sources.sha256.json').read_text())
    expected = profile['toolkit_files']
    runtime = root / 'src/runtime'
    actual = {p.name for p in runtime.iterdir() if p.is_file()}
    if set(expected) != actual:
        raise ValueError('Runtime file set differs from the validated profile')
    for name, digest in expected.items():
        if Path(name).name != name or not HASH.fullmatch(digest):
            raise ValueError('Invalid runtime source pin')
        if hashlib.sha256((runtime / name).read_bytes()).hexdigest() != digest:
            raise ValueError('Validated runtime bytes changed: ' + name)
    abi = json.loads((root / 'profiles/arch-x86_64-20261116.json').read_text())
    if (abi['architecture'] != 'x86_64' or abi['backend'] != 'criu' or
            abi['hardware_independent'] is not False or
            abi['requires_validated_seed_checkpoint'] is not True):
        raise ValueError('Profile must retain its actual bounded capabilities')
    for path, record in abi['elf_files'].items():
        if not path.startswith('/usr/') or not HASH.fullmatch(record['sha256']):
            raise ValueError('Invalid application ELF profile')
    workflow_count = 0
    for path in (root / '.github/workflows').glob('*.yml'):
        text = path.read_text()
        if 'pull_request_target' in text:
            raise ValueError('Privileged PR trigger is forbidden: ' + path.name)
        for action in re.findall(r'(?m)^\s*(?:-\s*)?uses:\s*([^\s#]+)', text):
            if action.startswith('./'):
                continue
            if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}', action):
                raise ValueError('Action must be pinned by full commit: ' + action)
        workflow_count += 1
    return {'status': 'PASS', 'source_files': len(files), 'python_files': python_count,
            'validated_runtime_files': len(expected), 'workflow_files': workflow_count,
            'live_process_operations': False, 'network_used': False,
            'general_secret_scan_claimed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.root.resolve())))
    except (OSError, ValueError, KeyError, SyntaxError) as error:
        print('repository-check: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
