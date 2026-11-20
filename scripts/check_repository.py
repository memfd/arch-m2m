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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_policy import release_tree
from workflow_policy import check_workflows

HASH = re.compile(r'[a-f0-9]{64}\Z')


def check_tree(tree) -> dict:
    """Validate the same in-memory bytes that are going into the release."""
    python_count = 0
    for relative, (data, _) in tree.items():
        path = Path(relative)
        if path.suffix == '.py' or (path.parent.name == 'frontends' and path.name == 'arch-m2m'):
            ast.parse(data, filename=str(relative))
            python_count += 1
        if path.suffix == '.json':
            json.loads(data)
    profile = json.loads(tree['profiles/runtime-sources.sha256.json'][0])
    expected = profile['toolkit_files']
    actual = {name.removeprefix('src/runtime/') for name in tree if name.startswith('src/runtime/')}
    if set(expected) != actual:
        raise ValueError('Runtime file set differs from the validated profile')
    for name, digest in expected.items():
        if Path(name).name != name or not HASH.fullmatch(digest):
            raise ValueError('Invalid runtime source pin')
        if hashlib.sha256(tree['src/runtime/' + name][0]).hexdigest() != digest:
            raise ValueError('Validated runtime bytes changed: ' + name)
    abi = json.loads(tree['profiles/arch-x86_64-20261116.json'][0])
    if (abi['architecture'] != 'x86_64' or abi['backend'] != 'criu' or
            abi['hardware_independent'] is not False or
            abi['requires_validated_seed_checkpoint'] is not True):
        raise ValueError('Profile must retain its actual bounded capabilities')
    for path, record in abi['elf_files'].items():
        if not path.startswith('/usr/') or not HASH.fullmatch(record['sha256']):
            raise ValueError('Invalid application ELF profile')
    workflow_count = check_workflows(tree)
    return {'status': 'PASS', 'source_files': len(tree), 'python_files': python_count,
            'validated_runtime_files': len(expected), 'workflow_files': workflow_count,
            'live_process_operations': False, 'network_used': False,
            'general_secret_scan_claimed': False}


def check(root: Path) -> dict:
    return check_tree(release_tree(root))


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
