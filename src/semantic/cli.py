"""Public semantic backend commands. No data-selected Python/plugin imports."""
import argparse
import json
from pathlib import Path
import sys

from . import backend, registry
from .errors import SemanticError


def parser():
    value = argparse.ArgumentParser(
        prog='arch-m2m',
        description='Export typed application state and reconstruct fresh native processes.',
        epilog='Only qualified owned namespaces and application states are admitted. '
               'No source machine stacks, TLS or CPU dispatch state are restored. '
               'Unknown versions, Nano startup provenance and unsafe continuations are refused.')
    actions = value.add_subparsers(dest='action', required=True)
    actions.add_parser('adapters', help='List implemented exact application profiles')
    for command in ['verify', 'inspect']:
        item = actions.add_parser(command, help='Read and validate an existing semantic bundle')
        item.add_argument('bundle', type=Path)
    save = actions.add_parser('capture', help='Capture an owned quiescent source into a NEW private bundle')
    save.add_argument('--owner', required=True, type=Path,
                      help='Qualified constructor-owner.json; an arbitrary PID is not accepted')
    save.add_argument('--output', required=True, type=Path)
    create = actions.add_parser('new', help='Start a fresh owned tmux/Bash source for future semantic exports')
    create.add_argument('--name', required=True)
    create.add_argument('--session', default='work')
    create.add_argument('--helpers-dir', type=Path)
    create.add_argument('--lab-root', type=Path)
    attach = actions.add_parser('attach', help='Attach to a published owned host semantic instance')
    attach.add_argument('--owner', required=True, type=Path)
    attach.add_argument('--session')
    listing = actions.add_parser('ls', help='List sessions in a published owned host semantic instance')
    listing.add_argument('--owner', required=True, type=Path)
    restore = actions.add_parser('restore', help='Create and qualify a NEW native target before activation')
    restore.add_argument('bundle', type=Path)
    restore.add_argument('--name', required=True)
    restore.add_argument('--tmux-debug', required=True, type=Path, help='Exact tmux3.8 DWARF file')
    restore.add_argument('--criu-runtime', required=True, type=Path, help='Exact validated target CRIU closure')
    restore.add_argument('--lab-root', type=Path,
                         help='Explicit isolated-lab mode; only /work/semantic/native is admitted')
    restore.add_argument('--helpers-dir', type=Path,
                         help='Trusted generic x86-64 helper software bundle with source/binary hashes')
    return value


def main(argv=None):
    args = parser().parse_args(argv)
    if args.action == 'adapters':
        result = {'backend': backend.BACKEND, 'architecture': 'x86_64',
                  'applications': [{'role': role, 'adapter': registry.get_adapter(role).identifier}
                                   for role in ['tmux', 'bash', 'nano']],
                  'arbitrary_process_adoption': False,
                  'requirements': ['exact qualified builds', 'supported quiescent source',
                                   'owned namespace', 'verified Nano startup configuration',
                                   'fresh native target', 'independent native checkpoint proof']}
    elif args.action == 'verify':
        result = backend.verify_bundle(args.bundle, allow_unattested=True)
    elif args.action == 'inspect':
        bundle = backend.Bundle(args.bundle, allow_unattested=True)
        proof = bundle.verify()
        result = {**proof, 'backend': bundle.manifest['backend'],
                  'source': bundle.manifest['source'],
                  'applications': [{'id': row['id'], 'role': row['role'], 'adapter': row['adapter']}
                                   for row in bundle.applications.values()],
                  'user_text_printed': False}
    elif args.action == 'capture':
        from .linux import export_owned
        result = export_owned(args.owner, args.output)
    elif args.action == 'new':
        from .linux import create_owned
        result = create_owned(name=args.name, session=args.session, lab_root=args.lab_root,
                              helpers_dir=args.helpers_dir)
    elif args.action in ['attach', 'ls']:
        from .client import run_client
        return run_client(args.owner, session=getattr(args, 'session', None),
                          arguments=['list-sessions'] if args.action == 'ls' else None)
    else:
        from .linux import LinuxProvider
        provider = LinuxProvider(name=args.name, tmux_debug=args.tmux_debug,
                                 criu_runtime=args.criu_runtime, lab_root=args.lab_root, helpers_dir=args.helpers_dir)
        result = backend.restore_bundle(provider, args.bundle)
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (SemanticError, OSError, ValueError) as error:
        print('arch-m2m: ' + str(error), file=sys.stderr)
        raise SystemExit(2)
