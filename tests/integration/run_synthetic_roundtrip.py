#!/usr/bin/env python3
"""Opt-in destructive-VM integration with an externally validated synthetic seed.

Never use a user's recovery checkpoint. This file is not installed by the package.
All namespaces and services it starts belong to a fresh disposable test VM.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import uuid

STATE = Path('/srv/arch-m2m/native')
MARKER = Path('/etc/arch-m2m-ci-disposable.json')
CLI = '/usr/bin/arch-m2m'
NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,45}\Z')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def trusted_json(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, 'Fixture control path must have no symlink components')
    info = path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            'Fixture control file must be root-owned and not writable by other users')
    for parent in path.parents:
        info = parent.stat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Fixture control ancestors must be root-owned directories not writable by other users')
    return json.loads(path.read_text())


def fixture_preflight(path):
    require(os.geteuid() == 0, 'Integration requires root on its disposable VM')
    marker = trusted_json(MARKER)
    require(marker == {'schema': 1, 'purpose': 'arch-m2m-synthetic-ci', 'disposable': True},
            'Disposable VM marker differs')
    require(not STATE.exists() and not STATE.is_symlink(), 'Operational state already exists; never test over a recovery instance')
    require(os.readlink('/proc/1/exe') == '/usr/lib/systemd/systemd', 'An actual Arch systemd VM is required')
    fixture = trusted_json(path)
    require(fixture.get('schema') == 1 and fixture.get('synthetic_only') is True and
            fixture.get('profile') == 'arch-x86_64-20261116', 'A validated synthetic fixture for this exact profile is required')
    checkpoints = fixture.get('checkpoints', [])
    require(checkpoints and len(checkpoints) <= 8 and len(checkpoints) == len(set(checkpoints)) and
            all(isinstance(n, str) and NAME.fullmatch(n) for n in checkpoints), 'Invalid fixture checkpoint names')
    require(fixture.get('seed') in checkpoints, 'Seed must be included with all capability parents')
    require(fixture.get('validation_record') == 'INDEPENDENT_SYNTHETIC_SEED_VALIDATED',
            'Fixture maintainer must independently validate the seed; this harness does not fabricate a gate')
    require(fixture.get('expected_applications', 0) >= 2, 'Expected native tree count is required')
    root = path.parent
    for name in checkpoints:
        checkpoint = root / 'checkpoints' / name
        require(checkpoint.is_dir() and checkpoint.resolve() == checkpoint, 'Fixture checkpoint path differs')
        require((checkpoint / 'validation-gate.json').is_file(), 'Seed validation gate missing')
    return fixture


def run(arguments, expected=0, timeout=120):
    result = subprocess.run(arguments, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    require(result.returncode == expected, 'Command failed: ' + ' '.join(arguments[:4]) + ' (output retained only on disposable VM)')
    return result.stdout


def client(instance, *arguments):
    return run([CLI, 'native', '--instance', instance, 'cli', '--', *arguments], timeout=30)


def send(instance, pane, text, enter=True):
    require(re.fullmatch(r'%[0-9]+', pane) is not None, 'Owned pane ID is invalid')
    client(instance, 'send-keys', '-t', pane, '-l', text)
    if enter:
        client(instance, 'send-keys', '-t', pane, 'Enter')


def read_private(instance, path, missing_ok=False):
    sys.path.insert(0, str(STATE / 'runtime'))
    import native_client
    import host_control
    pin = native_client.PinnedRuntime(STATE / 'instances' / instance / 'owner.json')
    try:
        result = host_control.enter_command(pin, ['/usr/bin/cat', path], capture_output=True, timeout=10)
        return result.stdout
    except subprocess.CalledProcessError:
        if missing_ok:
            return None
        raise
    finally:
        pin.close()


def await_file(instance, path, expected=None):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        content = read_private(instance, path, missing_ok=True)
        if content is not None and (expected is None or content == expected):
            return content
        time.sleep(.05)
    raise RuntimeError('Owned fixture did not reach the expected command boundary')


def captures(instance):
    panes = client(instance, 'list-panes', '-a', '-F', '#{pane_id}').decode().splitlines()
    return {pane: hashlib.sha256(client(instance, 'capture-pane', '-p', '-t', pane, '-S', '-')).hexdigest()
            for pane in panes}


def stop_owned(instance):
    path = STATE / 'instances' / instance
    if not path.exists():
        return
    owner_path = path / 'owner.json'
    # Never infer a PID or stop an existing service solely from its name.
    require(owner_path.is_file(), 'No published owner for failed startup; discard VM rather than guessing cleanup')
    sys.path.insert(0, str(STATE / 'runtime'))
    import native_client
    import host_control
    pin = native_client.PinnedRuntime(owner_path)
    try:
        host_control.exclusive(pin)
        config = json.loads((path / 'config.private.json').read_text())
        unit = 'arch-m2m-native-' + instance + '.service'
        require(config['service_unit'] == unit, 'Owned service identity differs')
        run(['/usr/bin/systemctl', 'stop', unit], timeout=20)
    finally:
        pin.close()


def stage_checkpoints(fixture_root, checkpoints):
    # Import the same copier used by the checked-out and installed native toolkit.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src/runtime'))
    import filesystem_bundle
    for name in checkpoints:
        filesystem_bundle.copy(fixture_root / 'checkpoints', STATE / 'checkpoints', [name])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--confirm-disposable', action='store_true', required=True)
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    fixture_path = args.fixture.absolute()
    fixture = fixture_preflight(fixture_path)
    if args.check_only:
        print(json.dumps({'status': 'SYNTHETIC_FIXTURE_PREREQUISITES_PRESENT', 'restore_tested': False}))
        return 0
    fixture_root = fixture_path.parent
    run([CLI, 'native', 'init', '--criu-runtime', str(fixture_root / 'criu-runtime')])
    stage_checkpoints(fixture_root, fixture['checkpoints'])
    run([CLI, 'native', 'verify', fixture['seed']])
    nonce = uuid.uuid4().hex[:12]
    source, restored = 'ci-source-' + nonce, 'ci-restored-' + nonce
    snapshot, session = 'ci-snapshot-' + nonce, 'ci-' + nonce
    instances = []
    report = {'status': 'RUNNING', 'synthetic_only': True, 'private_artifacts_uploaded': False}
    try:
        instances.append(source)
        run([CLI, 'native', 'restore', fixture['seed'], '--name', source])
        source_status = json.loads(run([CLI, 'native', '--instance', source, 'status']))
        require(source_status['applications'] == fixture['expected_applications'] and not source_status['frozen'],
                'Seed application count or activation state differs from fixture')
        pane = client(source, 'new-session', '-d', '-s', session, '-x', '100', '-y', '30', '-P', '-F', '#{pane_id}',
                      '/usr/bin/bash', '--noprofile', '--norc', '-i').decode().strip()
        ready, history_before = '/tmp/ci-ready-' + nonce, '/tmp/ci-history-before-' + nonce
        output, history_after = '/tmp/ci-output-' + nonce, '/tmp/ci-history-after-' + nonce
        token = 'STATE_' + nonce
        history_marker = 'HISTORY_' + nonce
        send(source, pane, 'HISTSIZE=1000; HISTFILE=/root/.ci-history-' + nonce +
             '; : > "$HISTFILE"; HISTCONTROL=; HISTIGNORE=; set -o history; export CI_STATE_TOKEN=' + token)
        send(source, pane, ': ' + history_marker)
        send(source, pane, 'builtin history -w ' + history_before + '; /usr/bin/printf ready > ' + ready)
        await_file(source, ready, b'ready')
        preimage = await_file(source, history_before)
        require(history_marker.encode() in preimage, 'History fixture was not present before dump')
        pending = '/usr/bin/printf "%s\\n" "$CI_STATE_TOKEN" > ' + output
        send(source, pane, pending, enter=False)
        # Observe the literal pending line before dumping; do not assume that
        # a fixed sleep drained the PTY on a loaded VM.
        deadline = time.monotonic() + 10
        while pending.encode() not in client(source, 'capture-pane', '-p', '-J', '-t', pane):
            require(time.monotonic() < deadline, 'Pending line did not reach the synthetic terminal')
            time.sleep(.05)
        before = captures(source)
        run([CLI, 'native', '--instance', source, 'save', snapshot])
        run([CLI, 'native', 'verify', snapshot])
        instances.append(restored)
        run([CLI, 'native', 'restore', snapshot, '--name', restored])
        require(captures(restored) == before, 'Pane contents differ after native restore')
        client(restored, 'send-keys', '-t', pane, 'Enter')
        require(await_file(restored, output, (token + '\n').encode()) == (token + '\n').encode(),
                'Saved partial input or variable did not continue')
        send(restored, pane, 'builtin history -w ' + history_after)
        require(history_marker.encode() in await_file(restored, history_after), 'Restored native history lost fixture entry')
        report.update(status='SYNTHETIC_NATIVE_ROUNDTRIP_PASS', panes=len(before),
                      pane_hashes_equal=True, pending_input_and_variable=True,
                      history_preimage_present=True, history_after_restore_present=True)
        print(json.dumps(report))
        return 0
    finally:
        failures = []
        for instance in reversed(instances):
            try:
                stop_owned(instance)
            except Exception as error:
                failures.append(type(error).__name__)
        if failures:
            print(json.dumps({'status': 'DISCARD_DISPOSABLE_VM', 'cleanup_failure_types': failures}), file=sys.stderr)
            if report['status'] == 'SYNTHETIC_NATIVE_ROUNDTRIP_PASS':
                raise RuntimeError('Roundtrip passed but owned cleanup did not; discard the VM')


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print('synthetic-integration: ' + str(error), file=sys.stderr)
        raise SystemExit(2)
