#!/usr/bin/env python3
"""Manual CLI acceptance on a disposable Arch host with qualified software."""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

# Reuse the native workflow's trusted, root-owned disposable-VM marker.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_synthetic_roundtrip import MARKER, require, trusted_json

STATE = Path('/srv/arch-m2m/semantic')
ASSETS = Path('/var/lib/arch-m2m-ci/semantic')
LIBRARY = Path('/usr/lib/arch-m2m')


def preflight():
    require(os.geteuid() == 0, 'Run on the disposable Arch VM as root')
    require(trusted_json(MARKER) == {'schema': 1, 'purpose': 'arch-m2m-synthetic-ci', 'disposable': True},
            'Disposable VM marker differs')
    require(not os.path.lexists(STATE.parent), 'Operational state already exists')
    require(os.readlink('/proc/1/exe') == '/usr/lib/systemd/systemd', 'Initial Arch systemd is required')
    require(trusted_json(ASSETS / 'fixture.json') == {'schema': 1, 'purpose': 'arch-m2m-semantic-ci'},
            'Semantic fixture marker differs')
    source = Path(__file__).resolve().parents[2] / 'src'
    sys.path.insert(0, str(source / 'launcher'))
    import bootstrap
    library, metadata = bootstrap.asset_paths()
    require(bootstrap.doctor(library, metadata, ASSETS / 'criu-runtime')['status'] == 'PROFILE_MATCH',
            'Qualified software and kernel profile required')
    debug = ASSETS / 'tmux.debug'
    require(debug.is_file() and debug.resolve() == debug and
            bootstrap.sha(debug) == json.loads((library / 'semantic/adapters/tmux/profile38.json').read_bytes())['debug_sha256'],
            'tmux DWARF does not match the adapter')


def wait_for(check, message):
    deadline = time.monotonic() + 15
    while not check():
        if time.monotonic() >= deadline:
            raise RuntimeError(message)
        time.sleep(.05)


def tmux(factory, *args):
    return factory.run(['/usr/bin/tmux', '-N', '-S', factory.owner['socket'], *args],
                       capture_output=True, text=True, timeout=20).stdout


def type_line(factory, pane, text, *, enter=True):
    tmux(factory, 'send-keys', '-t', pane, '-l', text)
    if enter:
        tmux(factory, 'send-keys', '-t', pane, 'Enter')


def private_file(factory, path):
    # Guarded host path to this factory's independently writable projection.
    factory.assert_owned()
    return factory.case / 'fs' / path.lstrip('/')


def seed(factory):
    require(factory.owner['private_home'] is True, 'Synthetic workload needs private files')
    prompt = tmux(factory, 'list-panes', '-F', '#{pane_id}').strip()
    editor = tmux(factory, 'new-window', '-d', '-P', '-F', '#{pane_id}', '-t', 'fixture:', '-n', 'editor',
                  '-c', '/root', '/usr/bin/bash', '--noprofile', '--norc', '-i').strip()
    type_line(factory, prompt,
              'for ((i=0; i<1024; i++)); do CI_ARRAY[i]="item-$i"; done; printf ready > /tmp/ci-ready')
    wait_for(lambda: private_file(factory, '/tmp/ci-ready').exists(), 'Bash fixture failed to initialize')
    type_line(factory, prompt, 'printf "%s" "${CI_ARRAY[1023]}" > /tmp/ci-result', enter=False)
    wait_for(lambda: 'CI_ARRAY[1023]' in tmux(factory, 'capture-pane', '-p', '-t', prompt),
             'Pending line did not reach Bash')
    private_file(factory, '/root/note.txt').write_text('original\n')
    type_line(factory, editor, 'nano -I --quotestr=x /root/note.txt')
    wait_for(lambda: 'original' in tmux(factory, 'capture-pane', '-p', '-t', editor),
             'nano did not open its buffer')
    type_line(factory, editor, 'unsaved-', enter=False)
    wait_for(lambda: 'unsaved-original' in tmux(factory, 'capture-pane', '-p', '-t', editor),
             'nano did not apply the unsaved edit')
    require(private_file(factory, '/root/note.txt').read_text() == 'original\n', 'Unexpected source-file write')
    return prompt, editor


def exercise(cli, work, runtime, debug):
    from semantic.backend import Bundle
    from semantic.linux import HOST_ROOT, compare_bundles, open_runtime_lock
    from semantic.native.factory import Factory

    def run(*args):
        completed = subprocess.run([*cli, *map(str, args)], stdin=subprocess.DEVNULL, capture_output=True,
                                   timeout=900)
        if completed.returncode:
            (work / (args[0] + '-error.log')).write_bytes(completed.stderr)
            raise RuntimeError(f'Semantic CLI failed during {args[0]}; see private fixture logs')
        return json.loads(completed.stdout)

    def prepare_case(cleanup, name):
        case = HOST_ROOT / 'instances' / name
        unit = 'arch-m2m-semantic-' + name + '.service'

        def property_value(key):
            result = subprocess.run(['/usr/bin/systemctl', 'show', unit, '-p', key, '--value'],
                                    capture_output=True, text=True, timeout=15)
            return result.stdout.strip()

        def retire():
            if property_value('ActiveState') in ('failed', 'inactive') or property_value('LoadState') == 'not-found':
                return
            # A published unit may outlive a timed-out CLI or its JSON reply.
            # Only stop it through its original, still-valid process owner.
            factory = Factory(case)
            require(factory.owner.get('service_unit') == unit, 'Unexpected test service identity')
            descriptor = open_runtime_lock(case)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                factory.assert_owned()
                factory.stop()
            finally:
                os.close(descriptor)

        require(not os.path.lexists(case) and property_value('LoadState') == 'not-found',
                'Synthetic case name is already in use')
        cleanup.callback(retire)
        return case

    nonce = uuid.uuid4().hex[:12]
    source = 'ci-source-' + nonce
    target = 'ci-target-' + nonce
    before, after = work / 'before', work / 'after'
    (work / 'instances.json').write_text(json.dumps([source, target]))
    with contextlib.ExitStack() as cleanup:
        source_case = prepare_case(cleanup, source)
        created = run('new', '--name', source, '--session', 'fixture')
        src = Factory(source_case)
        require(created['owner'] == str(src.case / 'constructor-owner.json'), 'Unexpected source owner')
        prompt, editor = seed(src)
        run('capture', '--owner', created['owner'], '--output', before)
        require(run('verify', before)['applications'] == 4, 'Incomplete application coverage')
        target_case = prepare_case(cleanup, target)
        proof = run('restore', before, '--name', target, '--criu-runtime', runtime, '--tmux-debug', debug)
        dst = Factory(target_case)
        (work / 'restore-proof.json').write_text(json.dumps(proof['native_checkpoint']))
        require(proof['native_checkpoint']['status'] == 'NATIVE_CHECKPOINT_ROUNDTRIP_VERIFIED',
                'Independent native checkpoint proof missing')
        run('capture', '--owner', dst.case / 'constructor-owner.json', '--output', after)
        expected, actual = Bundle(before), Bundle(after)
        expected.verify()
        actual.verify()
        comparison = compare_bundles(expected, actual)
        require(comparison['status'] == 'SEMANTIC_AND_RESOURCES_VERIFIED', 'Restored bundle differs')
        tmux(dst, 'send-keys', '-t', prompt, 'Enter')
        result = private_file(dst, '/tmp/ci-result')
        wait_for(lambda: result.is_file() and result.read_bytes() == b'item-1023',
                 'Restored pending command or indexed array differs')
        tmux(dst, 'send-keys', '-t', editor, 'C-o', 'Enter')
        wait_for(lambda: private_file(dst, '/root/note.txt').read_bytes() == b'unsaved-original\n',
                 'Restored editor did not save the expected bytes')
        tmux(dst, 'send-keys', '-t', editor, 'C-x')
        wait_for(lambda: tmux(dst, 'display-message', '-p', '-t', editor, '#{pane_current_command}').strip() == 'bash',
                 'Parent shell did not regain the pane')
        require(private_file(src, '/root/note.txt').read_bytes() == b'original\n', 'Source file was modified')
    return {'status': 'PUBLIC_SEMANTIC_ROUNDTRIP_PASS', 'applications': 4, 'native_checkpoint': True,
            'recaptured_state_equal': True, 'bash_continuation': True, 'nano_save_and_exit': True}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--confirm-disposable', action='store_true', required=True)
    p.add_argument('--check-only', action='store_true')
    args = p.parse_args()
    os.umask(0o077)
    preflight()
    if args.check_only:
        return
    sys.path.insert(0, str(LIBRARY))
    from semantic.linux import initialize_state
    from semantic.native.checkpoint import verify_criu
    root = initialize_state(STATE)
    runtime = root / 'runtime/criu-runtime'
    shutil.copytree(ASSETS / 'criu-runtime', runtime, symlinks=True)
    verify_criu(runtime)
    work = Path(tempfile.mkdtemp(prefix='semantic-ci-', dir=root))
    print(json.dumps(exercise(['/usr/bin/arch-m2m'], work, runtime, ASSETS / 'tmux.debug')))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
