#!/usr/bin/python3 -I
"""Command line interface for Arch process migration."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootstrap


def native(argv, library, metadata):
    parser = argparse.ArgumentParser(
        prog='arch-m2m native',
        description='Manage machine checkpoints with the pinned CRIU runtime.',
        epilog='Instance commands: ls, status, attach, cli, use, checkpoints, '
               'instances, save, verify, restore. Use COMMAND --help for arguments.')
    sub = parser.add_subparsers(dest='command')
    doctor = sub.add_parser('doctor', help='Check environment and runtime dependencies')
    doctor.add_argument('--json', action='store_true')
    doctor.add_argument('--criu-runtime', type=Path)
    init = sub.add_parser('init', help='Initialize a new private native state directory')
    init.add_argument('--criu-runtime', required=True, type=Path)
    if not argv or argv[0] in ('--help', '-h', 'doctor', 'init'):
        args = parser.parse_args(argv)
        if not args.command:
            parser.print_help()
            return 0
        if args.command == 'init':
            print(json.dumps(bootstrap.initialize(library, metadata, args.criu_runtime)))
            return 0
        report = bootstrap.doctor(library, metadata, args.criu_runtime)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(report['status'] + ': ' + report['profile'])
            for row in report['checks']:
                print(('OK ' if row['ok'] else 'MISSING/MISMATCH ') +
                      row['check'] + ': ' + row['detail'])
            print(report['cpu_compatibility'])
        return 0 if report['status'] == 'PROFILE_MATCH' else 2
    if any(arg in ('--help', '-h') for arg in argv) and '--' not in argv:
        path = library / 'frontends/arch-m2m'
    else:
        path = bootstrap.frontend()
        # An operator may install the new package while the selected tmux
        # still uses a previously initialized state directory. Keep ordinary
        # terminal access, but never claim new save/verification guarantees
        # by dispatching checkpoint commands into an older controller.
        options = argparse.ArgumentParser(add_help=False)
        options.add_argument('--instance')
        options.add_argument('operation', nargs='?')
        action, _ = options.parse_known_args(argv)
        if action.operation in {'save', 'verify', 'restore'}:
            bootstrap.require_current_toolkit(metadata)
    os.execv('/usr/bin/python3', ['/usr/bin/python3', '-I', str(path), *argv])


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    library, metadata = bootstrap.asset_paths()
    if argv == ['--version']:
        print('arch-m2m ' + (metadata / 'VERSION').read_text().strip())
        return 0
    if argv[:1] == ['native']:
        return native(argv[1:], library, metadata)
    sys.path.insert(0, str(library))
    from semantic import cli
    if not argv or argv in (['--help'], ['-h']):
        cli.parser().print_help()
        print('\n  native       Manage CPU-compatible CRIU checkpoints (arch-m2m native --help).')
        return 0
    return cli.main(argv)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (bootstrap.BootstrapError, OSError, ValueError, RuntimeError) as error:
        print('arch-m2m: ' + str(error), file=sys.stderr)
        raise SystemExit(2)
