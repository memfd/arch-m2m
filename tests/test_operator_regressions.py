#!/usr/bin/python3
"""Focused local regressions. No SSH, namespaces, real cgroups, or live processes."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
RUNTIME = HERE.parent / 'src' / 'runtime'
sys.path.insert(0, str(RUNTIME))
import host_control as control
import snapshot_worker as worker


class OperatorRegression(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='arch-operator-regression-')
        self.base = Path(self.temporary.name).resolve()
        self.addCleanup(self.temporary.cleanup)

    def file(self, relative, content):
        path = self.base / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(0o600)
        return path

    def test_generated_data_without_manifest_mtime(self):
        source = self.file('source', 'owned generated locale fixture\n')
        timestamp = 1_700_000_000_123_456_789
        os.utime(source, ns=(timestamp, timestamp))
        target = self.base / 'private/mapped-data/cache'
        entry = {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o644,
                 'sha256': control.sha(source)}
        control.copy_file(source, target, entry)
        self.assertEqual(target.read_bytes(), source.read_bytes())
        self.assertEqual(target.stat().st_mtime_ns, timestamp)
        self.assertEqual(target.stat().st_mode & 0o777, 0o644)

    def test_user_file_explicit_mtime_is_retained(self):
        source = self.file('source', 'owned history fixture\n')
        timestamp = 1_699_999_999_123_456_789
        target = self.base / 'private/user-files/history'
        entry = {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o600,
                 'mtime_ns': timestamp, 'sha256': control.sha(source)}
        control.copy_file(source, target, entry)
        self.assertEqual(target.stat().st_mtime_ns, timestamp)
        self.assertEqual(control.sha(target), entry['sha256'])

    def test_existing_and_missing_symlink_ancestors_are_rejected(self):
        outside = self.base / 'outside'
        (outside / 'existing').mkdir(parents=True)
        link = self.base / 'logical-link'
        link.symlink_to(outside, target_is_directory=True)
        for suffix in ['existing', 'missing/child']:
            with self.subTest(path=suffix), self.assertRaisesRegex(AssertionError, 'symlinked ancestor'):
                control.ensure_dir(link / suffix)
        self.assertFalse((outside / 'missing').exists())
        (self.base / 'ordinary').mkdir()
        control.ensure_dir(self.base / 'ordinary/child', uid=os.getuid(), gid=os.getgid())
        self.assertTrue((self.base / 'ordinary/child').is_dir())

    def test_native_tree_copy_and_restore_preserve_owners_times_and_aliases(self):
        source = self.base / 'source'
        tmp = source / 'fs/tmp'
        nested = tmp / 'sub'
        config = source / 'nano/configs'
        nested.mkdir(parents=True); config.mkdir(parents=True)
        original = tmp / 'one'
        original.write_bytes(b'common inode')
        os.link(original, nested/'two')
        link = tmp / 'dangling'
        link.symlink_to('missing-relative-file')
        (config/'root.rc').write_bytes(b'# fixture')
        os.link(config/'root.rc', config/'second.rc')
        uid = 65534 if os.geteuid() == 0 else os.getuid()
        gid = 65534 if os.geteuid() == 0 else os.getgid()
        stamp = 1_678_123_456_123_456_789
        for path in (nested, original, link, config/'root.rc'):
            os.chown(path, uid, gid, follow_symlinks=False)
            os.utime(path, ns=(stamp, stamp), follow_symlinks=False)
        original.chmod(0o640)
        captured = self.base / 'captured'
        items = control.filesystem_bundle.copy(source, captured, ['fs', 'nano'])
        self.assertEqual(items['fs/tmp/one']['hardlink_group'], 'fs/tmp/one')
        control.check_link_domains(items)
        manifest = {'filesystem_asset_paths':['fs','nano'], 'filesystem_inventory':items,
                    'filesystem_inventory_version':2}
        restored = self.base/'private'
        alias = self.base/'alias'
        control.project_filesystem(captured, restored, alias, manifest)
        for path in (restored/'tmp/sub', restored/'tmp/one', restored/'tmp/dangling', alias/'nano/configs/root.rc'):
            info = path.lstat()
            self.assertEqual((info.st_uid, info.st_gid, info.st_mtime_ns), (uid, gid, stamp))
        self.assertEqual(stat.S_IMODE((restored/'tmp/one').stat().st_mode), 0o640)
        self.assertEqual(os.readlink(restored/'tmp/dangling'), 'missing-relative-file')
        self.assertTrue((alias/'nano/configs/root.rc').samefile(alias/'nano/configs/second.rc'))
        self.assertTrue((restored/'tmp/one').samefile(restored/'tmp/sub/two'))
        (restored/'tmp/one').write_bytes(b'changed')
        self.assertEqual((restored/'tmp/sub/two').read_bytes(), b'changed')
        self.assertEqual((captured/'fs/tmp/one').read_bytes(), b'common inode')
        self.assertEqual(original.read_bytes(), b'common inode')

    def test_partial_hardlink_groups_and_unattested_tree_changes_refused(self):
        source = self.base/'source'
        folder = source/'fs/tmp';folder.mkdir(parents=True)
        file = folder/'bytes';file.write_bytes(b'same bytes')
        outside = self.base/'unprojected'
        os.link(file, outside)
        with self.assertRaisesRegex(ValueError, 'outside'):
            control.filesystem_bundle.copy(source, self.base/'refused', ['fs'])
        self.assertFalse((self.base/'refused').exists())
        outside.unlink()
        other = source/'nano/config';other.parent.mkdir();os.link(file, other)
        inventory = control.filesystem_bundle.inventory(source, ['fs','nano'])
        with self.assertRaisesRegex(ValueError, 'crosses'):
            control.check_link_domains(inventory)
        other.unlink()
        other = folder/'other'
        os.link(file, other)
        manifest = {'filesystem_asset_paths':['fs'], 'filesystem_inventory_version':2,
                    'filesystem_inventory':control.filesystem_bundle.inventory(source,['fs'])}
        stamp = folder.stat().st_mtime_ns
        other.unlink();shutil.copy2(file, other);os.utime(folder,ns=(stamp, stamp))
        with self.assertRaisesRegex(ValueError, 'differs from the saved inventory'):
            control.project_filesystem(source, self.base/'private', self.base/'alias', manifest)

    def test_legacy_inventory_omits_only_unrecorded_directory_mtime(self):
        source = self.base/'source'
        folder = source/'fs/tmp';folder.mkdir(parents=True)
        file = folder/'data';file.write_bytes(b'synthetic')
        inventory = control.filesystem_bundle.inventory(source, ['fs'], version=1)
        self.assertNotIn('mtime_ns', inventory['fs/tmp'])
        self.assertIn('mtime_ns', inventory['fs/tmp/data'])
        manifest = {'filesystem_asset_paths':['fs'],'filesystem_inventory':inventory}
        control.project_filesystem(source, self.base/'private', self.base/'alias', manifest)
        self.assertEqual((self.base/'private/tmp/data').read_bytes(), b'synthetic')

    def test_configured_absent_history_refused_by_capture_and_restore_admission(self):
        missing = self.base/'new-history'
        instance = self.base/'instance';instance.mkdir()
        (instance/'config.private.json').write_text('{"data_mounts":[]}')
        with mock.patch.object(worker,'BASE',HERE.parent/'src'), \
                mock.patch.object(worker,'bash_histfile',return_value=b'/root/new-history'), \
                mock.patch.object(worker,'logical_file',return_value=missing), \
                self.assertRaisesRegex(RuntimeError,'Configured HISTFILE is absent'):
            worker.files({'instance':str(instance)},[{'exe':'/usr/bin/bash','pid':1,'cwd_b64':'Lw=='}],self.base/'cp')
        self.assertFalse(missing.exists())
        profile = {'histories':[{'logical':'/root/new-history'}],'absent_histfiles':['/root/new-history']}
        manifest = {'projection_profile':profile,'filesystem_inventory':{}}
        with self.assertRaisesRegex(ValueError, 'absent HISTFILE'):
            control.verify_histories(manifest)
        profile['absent_histfiles'] = []
        with self.assertRaisesRegex(ValueError, 'no captured regular file'):
            control.verify_histories(manifest)
        manifest['filesystem_inventory']['fs/root/new-history'] = {'kind':'regular'}
        control.verify_histories(manifest)

    def fake_pin(self):
        group = self.base / 'group'
        group.mkdir()
        (group / 'cgroup.events').write_text('frozen 0\n')
        (group / 'cgroup.procs').write_text('10\n11\n12\n')
        identity = {'dev': group.stat().st_dev, 'ino': group.stat().st_ino}
        owner = {'app_cgroup_host_path': str(group), 'app_cgroup_identity': identity,
                 'socket_logical': '/unused/test.sock', 'server_host_pid': 10,
                 'pid_namespace': 'pid:[999]', 'instance': str(self.base / 'instances/test')}
        return types.SimpleNamespace(owner=owner, close=mock.Mock(),
                                     _check_processes=mock.Mock(), alive=mock.Mock()), group

    @staticmethod
    @contextlib.contextmanager
    def save_lease(group, freeze):
        lease = types.SimpleNamespace(armed=False, released=False)
        def arm():
            lease.armed = True
            freeze(group, 1)
        lease.freeze = arm
        try:
            yield lease
        finally:
            if lease.armed:
                freeze(group, 0)
                lease.released = True

    def test_freeze_timeout_still_requests_thaw_and_closes_lock(self):
        pin, group = self.fake_pin()
        (self.base / 'instances/test').mkdir(parents=True)
        calls = []
        def freeze(_group, value):
            calls.append(value)
            if value:
                raise TimeoutError('owned simulated freezer timeout')
        with mock.patch.object(control.save_guard, 'guarded_save', return_value=self.save_lease(group, freeze)), \
             mock.patch.multiple(control, BASE=self.base, owned_base=mock.Mock(),
                                 exclusive=mock.Mock(),
                                 enter_command=mock.Mock(return_value=types.SimpleNamespace(stdout=''))), \
             mock.patch.object(control.native_client, 'PinnedRuntime', return_value=pin):
            with self.assertRaises(TimeoutError):
                control.save('test', 'unused')
        self.assertEqual(calls, [1, 0])
        pin.close.assert_called_once()
        self.assertFalse((self.base / 'checkpoints/unused').exists())
        self.assertEqual(json.loads((self.base / 'instances/test/last-save-freeze-cleanup.json').read_text())['frozen_after'], 0)

    def test_failed_dump_helper_thaws_and_preserves_failure_directory(self):
        pin, group = self.fake_pin()
        (self.base / 'instances/test').mkdir(parents=True)
        (self.base / 'checkpoints').mkdir()
        calls = []
        command = mock.Mock(side_effect=[types.SimpleNamespace(stdout=''),
                                        subprocess.CalledProcessError(2, ['owned-helper'])])
        with mock.patch.object(control.save_guard, 'guarded_save',
                               return_value=self.save_lease(group, lambda _, value: calls.append(value))), \
             mock.patch.multiple(control, BASE=self.base, owned_base=mock.Mock(),
                                 exclusive=mock.Mock(),
                                 dynamic_owner=mock.Mock(return_value=pin.owner), enter_command=command), \
             mock.patch.object(control.native_client, 'PinnedRuntime', return_value=pin), \
             mock.patch.object(control, 'verify_checkpoint') as verify:
            with self.assertRaises(subprocess.CalledProcessError):
                control.save('test', 'failed-checkpoint')
        self.assertEqual(calls, [1, 0])
        pin.close.assert_called_once()
        verify.assert_not_called()
        checkpoint = self.base / 'checkpoints/failed-checkpoint'
        self.assertTrue((checkpoint / 'freeze-cleanup.json').is_file())
        self.assertFalse((checkpoint / 'validation-gate.json').exists())

    def test_post_thaw_retries_only_known_boundary_then_requires_strict_pass(self):
        instance = self.base / 'instance'
        instance.mkdir()
        calls = []
        reports = [{'status': 'FAIL', 'error_type': 'RuntimeError',
                    'error': 'Bash is not at a native Readline input boundary'},
                   {'status': 'PASS', 'bash_admission': {
                       'status': 'BOUNDED_NATIVE_BASH_ADMISSION_PASS', 'pre_resume_phase': False}}]
        def command(_pin, _args, **_kwargs):
            current = reports.pop(0)
            (instance / 'post-thaw-resource-report.private.json').write_text(json.dumps(current))
            if current['status'] == 'FAIL':
                raise subprocess.CalledProcessError(2, ['owned-helper'])
        with mock.patch.object(control, 'freeze', side_effect=lambda _g, value: calls.append(value)), \
             mock.patch.object(control.time, 'sleep'), mock.patch.object(control, 'enter_command', side_effect=command):
            control.await_restored_idle(None, instance, self.base / 'fake-cgroup')
        self.assertEqual(calls, [0, 1, 0, 1])
        proof = json.loads((instance / 'post-thaw-readiness.json').read_text())
        self.assertEqual(proof['status'], 'STRICT_IDLE_ADMISSION_PASS')
        self.assertEqual(len(proof['attempts']), 2)

    def test_post_thaw_does_not_retry_invalid_native_state(self):
        instance = self.base / 'instance'
        instance.mkdir()
        calls = []
        def command(_pin, _args, **_kwargs):
            (instance / 'post-thaw-resource-report.private.json').write_text(json.dumps({
                'status': 'FAIL', 'error_type': 'RuntimeError',
                'error': 'Readline return-buffer alias is inconsistent'}))
            raise subprocess.CalledProcessError(2, ['owned-helper'])
        with mock.patch.object(control, 'freeze', side_effect=lambda _g, value: calls.append(value)), \
             mock.patch.object(control.time, 'sleep'), mock.patch.object(control, 'enter_command', side_effect=command) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                control.await_restored_idle(None, instance, self.base / 'fake-cgroup')
        self.assertEqual(calls, [0, 1])
        self.assertEqual(run.call_count, 1)

    def phase_fixture(self, admission):
        instance = self.base / 'instances/test'
        instance.mkdir(parents=True)
        source = self.file('checkpoints/source/manifest.private.json', json.dumps({'bash_admission': admission}))
        self.file('instances/test/owner.json', json.dumps({'instance': str(instance), 'pre_resume_hook_verified': True}))
        self.file('instances/test/config.private.json', json.dumps({
            'checkpoint': str(source.parent), 'manifest_sha256': control.sha(source)}))
        self.file('instances/test/ready.json', json.dumps({'status': 'READY_FROZEN'}))
        return instance

    def run_phase_worker(self, instance, *extra):
        argv = ['snapshot_worker.py', '--owner', str(instance / 'owner.json'),
                '--report', str(instance / 'restore-resource-report.private.json'), *extra]
        actual_stat = Path.stat
        def owner_stat(path, *args, **kwargs):
            value = actual_stat(path, *args, **kwargs)
            if path == instance / 'owner.json':
                return types.SimpleNamespace(st_uid=0, st_mode=value.st_mode)
            return value
        with mock.patch.object(Path, 'stat', owner_stat), mock.patch.object(worker, 'BASE', self.base), mock.patch.object(sys, 'argv', argv), \
             mock.patch.object(worker, 'resources', return_value=([], {})), \
             mock.patch.object(worker.bash_idle_profile, 'admit', return_value={
                 'status': 'BOUNDED_NATIVE_BASH_ADMISSION_PASS'}) as admit, contextlib.redirect_stdout(io.StringIO()):
            worker.main()
            return admit.call_args

    def test_pre_resume_requires_saved_strict_phase(self):
        instance = self.phase_fixture({'status': 'BOUNDED_NATIVE_BASH_ADMISSION_PASS', 'pre_resume_phase': False})
        call = self.run_phase_worker(instance, '--pre-resume')
        self.assertTrue(call.kwargs['pre_resume'])
        source = self.base / 'checkpoints/source/manifest.private.json'
        source.write_text(json.dumps({'bash_admission': {
            'status': 'BOUNDED_NATIVE_BASH_ADMISSION_PASS', 'pre_resume_phase': True}}))
        config = instance / 'config.private.json'
        cfg = json.loads(config.read_text());cfg['manifest_sha256'] = control.sha(source)
        config.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(RuntimeError, 'Source lacks a proven'):
            self.run_phase_worker(instance, '--pre-resume')

    def test_normal_audit_never_enables_pre_resume(self):
        instance = self.phase_fixture({})
        call = self.run_phase_worker(instance)
        self.assertFalse(call.kwargs['pre_resume'])

    def test_activated_instance_cannot_use_pre_resume_audit(self):
        instance = self.phase_fixture({'status': 'BOUNDED_NATIVE_BASH_ADMISSION_PASS', 'pre_resume_phase': False})
        (instance / 'activation-report.json').write_text('{}')
        with self.assertRaisesRegex(RuntimeError, 'phase is not proven'):
            self.run_phase_worker(instance, '--pre-resume')

    def test_running_unsupported_job_is_reported_alive(self):
        pin, _group = self.fake_pin()
        stream = io.StringIO()
        with mock.patch.multiple(control, BASE=self.base, owned_base=mock.Mock(),
                                 dynamic_owner=mock.Mock(side_effect=AssertionError('Unsupported app or active tracer'))), \
             mock.patch.object(control.native_client, 'PinnedRuntime', return_value=pin), \
             contextlib.redirect_stdout(stream):
            control.status('test')
        result = json.loads(stream.getvalue())
        self.assertEqual(result['status'], 'OWNED_NATIVE_RUNTIME_ALIVE')
        self.assertFalse(result['snapshot_supported'])
        self.assertEqual(result['applications'], 3)
        pin._check_processes.assert_called_once()
        pin.close.assert_called_once()

    def test_toolkit_bytes_are_copied_and_mutation_rejected(self):
        runtime = self.base / 'runtime';runtime.mkdir()
        for name in worker.TOOLKIT_FILES:
            self.file('runtime/' + name, 'owned fixture for ' + name + '\n')
        checkpoint = self.base / 'checkpoint';checkpoint.mkdir()
        with mock.patch.object(worker, 'BASE', self.base):
            profile = worker.capture_toolkit(checkpoint)
            self.assertEqual(set(profile), set(worker.TOOLKIT_FILES))
            worker.verify_toolkit_capture(checkpoint, profile)
            target = checkpoint / 'toolkit' / worker.TOOLKIT_FILES[0]
            target.write_text('changed captured bytes')
            with self.assertRaisesRegex(RuntimeError, 'Captured toolkit bytes changed'):
                worker.verify_toolkit_capture(checkpoint, profile)
            target.write_bytes((runtime / target.name).read_bytes())
            (runtime / target.name).write_text('changed installed runtime')
            with self.assertRaisesRegex(RuntimeError, 'Runtime toolkit changed'):
                worker.verify_toolkit_capture(checkpoint, profile)

    def test_only_open_added_largefile_on_same_pty_is_normalized(self):
        old = {'mode': 0o20620, 'target': '/dev/pts/0', 'rdev': os.makedev(136, 0),
               'flags': 2, 'cloexec': False, 'tty': {'termios_hex': 'unchanged'}}
        new = dict(old, flags=0x8002)
        source = [{'pid': 12, 'fds': {'0': old}}]
        restored = [{'pid': 12, 'fds': {'0': new}}]
        differences, normalized = control.compare_restored_resources(source, restored)
        self.assertEqual(differences, [])
        self.assertEqual(len(normalized), 1)
        self.assertEqual(new['flags'], 0x8002, 'Raw evidence must not be rewritten')
        for change in [{'target': '/dev/null'}, {'rdev': os.makedev(136, 1)},
                       {'flags': 0x8802}, {'cloexec': True}, {'tty': {'termios_hex': 'changed'}}]:
            with self.subTest(change=change):
                modified = [{'pid': 12, 'fds': {'0': dict(new, **change)}}]
                self.assertTrue(control.compare_restored_resources(source, modified)[0])
        regular_old = dict(old, mode=0o100600, target='/usr/share/fixture')
        regular_new = dict(regular_old, flags=0x8002)
        self.assertTrue(control.compare_restored_resources(
            [{'pid': 12, 'fds': {'0': regular_old}}],
            [{'pid': 12, 'fds': {'0': regular_new}}])[0])


if __name__ == '__main__':
    unittest.main(verbosity=2)
