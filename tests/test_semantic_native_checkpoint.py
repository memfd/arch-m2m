"""Native qualification invariants without running CRIU or touching namespaces."""
from pathlib import Path
import copy
import json
import os
import socket
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from semantic.native import checkpoint as native
from semantic.errors import InvalidState


class NativeCheckpointTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='native-checkpoint-test-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        # The test container adds a physical SELinux label even to fresh /tmp
        # files. Positive fixtures model the admitted no-xattr file profile.
        patcher = mock.patch.object(native.os, 'listxattr', return_value=[])
        patcher.start();self.addCleanup(patcher.stop)

    def test_checkpoint_below_source_case_is_refused_before_mkdir(self):
        case = self.root / 'source-case';case.mkdir()
        destination = case / 'native-checkpoint'
        factory = mock.Mock(spec=native.Factory)
        factory.case = case;factory.owner = {'phase': 'supervising'}
        with mock.patch.object(native, 'factory_mode', return_value='lab'), \
             mock.patch.object(native, 'mode_scope', return_value=self.root), \
             mock.patch.object(native, 'validate_ctty'):
            with self.assertRaisesRegex(native.OwnershipError, 'outside the source case'):
                native.snapshot_owned(factory, destination, {}, runtime_dir='/unused')
        self.assertFalse(destination.exists())

    def test_local_native_label_is_recorded_but_never_set_or_removed(self):
        source = self.root / 'source';source.mkdir();(source / 'data').write_bytes(b'native data')
        label = {'security.selinux': b'unconfined_u:object_r:var_t:s0\0'}
        with mock.patch.object(native, 'native_security_xattrs', return_value=label), \
             mock.patch.object(native.os, 'setxattr') as setting, \
             mock.patch.object(native.os, 'removexattr') as removing:
            inventory = native.filesystem_inventory(source)
            self.assertEqual(inventory['data']['native_xattrs'],
                             {'security.selinux': native.base64.b64encode(label['security.selinux']).decode()})
            native.copy_filesystem(source, self.root / 'copy', inventory)
            setting.assert_not_called();removing.assert_not_called()

    def test_copy_refuses_different_inherited_security_label(self):
        source = self.root / 'source';source.mkdir();(source / 'data').write_bytes(b'native data')
        with mock.patch.object(native, 'native_security_xattrs', return_value={'security.selinux': b'source'}):
            inventory = native.filesystem_inventory(source)
        with mock.patch.object(native, 'native_security_xattrs', return_value={'security.selinux': b'different'}), \
             mock.patch.object(native.os, 'setxattr') as setting:
            with self.assertRaisesRegex(native.OwnershipError, 'another native security label'):
                native.copy_filesystem(source, self.root / 'copy', inventory)
            setting.assert_not_called()

    def test_named_directory_label_transition_is_recorded_and_preserved(self):
        source = self.root / 'source';source.mkdir();(source / 'tmp').mkdir()
        target = self.root / 'copy'
        def attributes(queried, *, follow_symlinks, check_parent):
            self.assertFalse(follow_symlinks)
            self.assertFalse(check_parent)
            label = b'unconfined_u:object_r:tmp_t:s0\0' if Path(queried).name == 'tmp' else b'unconfined_u:object_r:var_t:s0\0'
            return {'security.selinux': label}
        with mock.patch.object(native, 'native_security_xattrs', side_effect=attributes), \
             mock.patch.object(native.os, 'setxattr') as setting, \
             mock.patch.object(native.os, 'removexattr') as removing:
            inventory = native.filesystem_inventory(source)
            native.copy_filesystem(source, target, inventory)
            self.assertEqual(native.filesystem_inventory(target), inventory)
            setting.assert_not_called();removing.assert_not_called()

    def test_custom_label_cannot_replace_naturally_generated_destination_label(self):
        source = self.root / 'source';source.mkdir();(source / 'tmp').mkdir()
        def attributes(queried, **unused):
            label = b'custom_t' if Path(queried).is_relative_to(source) else b'tmp_t'
            return {'security.selinux': b'unconfined_u:object_r:' + label + b':s0\0'}
        with mock.patch.object(native, 'native_security_xattrs', side_effect=attributes), \
             mock.patch.object(native.os, 'setxattr') as setting:
            inventory = native.filesystem_inventory(source)
            with self.assertRaisesRegex(native.OwnershipError, 'another native security label'):
                native.copy_filesystem(source, self.root / 'copy', inventory)
            setting.assert_not_called()

    def test_restore_mounts_disable_userspace_mount_table_bookkeeping(self):
        with mock.patch.object(native.subprocess, 'run') as run:
            native.mount_without_mtab(['/usr/bin/mount', '--bind', '/owned/run', '/run'])
            run.assert_called_once_with(['/usr/bin/mount', '--no-mtab', '--bind', '/owned/run', '/run'],
                                        check=True, capture_output=True, timeout=30)
            with self.assertRaisesRegex(native.OwnershipError, 'controlled mount'):
                native.mount_without_mtab(['/usr/bin/sh', '-c', 'ignored'])
            self.assertEqual(run.call_count, 1)

    def test_unknown_checkpoint_mode_is_rejected(self):
        with self.assertRaisesRegex(native.OwnershipError, 'Unsupported native checkpoint mode'):
            native.mode_scope('shared-host-root')

    def test_host_private_owner_requires_matching_service_and_private_home(self):
        factory = mock.Mock(spec=native.Factory)
        factory.case = native.HOST_BASE / 'instances/example'
        factory.owner = {'service_unit': 'arch-m2m-semantic-example.service', 'private_home': True}
        with mock.patch.object(native, 'owned_host_root', return_value=native.HOST_BASE), \
             mock.patch.object(native.os, 'readlink', return_value='/usr/lib/systemd/systemd'):
            self.assertEqual(native.factory_mode(factory), 'host-private')
            factory.owner['private_home'] = False
            with self.assertRaisesRegex(native.OwnershipError, 'private-home Factory'):
                native.factory_mode(factory)
            factory.owner.update(private_home=True, service_unit='unrelated.service')
            with self.assertRaisesRegex(native.OwnershipError, 'private-home Factory'):
                native.factory_mode(factory)

    def test_criu_cache_cleanup_never_removes_preexisting_nonempty_data(self):
        path = self.root / 'criu.kdat.tmp';path.write_bytes(b'not a CRIU scratch file');path.chmod(0o600)
        with self.assertRaisesRegex(native.OwnershipError, 'Unexpected file'):
            native.remove_new_criu_cache_artifact(path)
        self.assertEqual(path.read_bytes(), b'not a CRIU scratch file')

    def test_filesystem_copy_preserves_data_and_metadata(self):
        source = self.root / 'source';source.mkdir()
        (source / 'root').mkdir(mode=0o700)
        path = source / 'root/document';path.write_bytes(b'public data\0tail');path.chmod(0o600)
        os.utime(path, ns=(1700000000123456789, 1700000000123456789))
        inventory = native.filesystem_inventory(source)
        target = self.root / 'target'
        native.copy_filesystem(source, target, inventory)
        self.assertEqual(native.filesystem_inventory(target), inventory)
        self.assertEqual((target / 'root/document').read_bytes(), path.read_bytes())

    def test_only_declared_listener_socket_may_be_omitted(self):
        source = self.root / 'source';source.mkdir()
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(source / 'socket'))
        with self.assertRaises(Exception):native.filesystem_inventory(source)
        self.assertEqual(native.filesystem_inventory(source, skip_socket='socket'), {})

    def test_native_filesystem_symlink_cannot_redirect_copy_writes(self):
        source = self.root / 'source';source.mkdir()
        outside = self.root / 'outside';outside.mkdir()
        (source / 'redirect').symlink_to(outside, target_is_directory=True)
        inventory = native.filesystem_inventory(source)
        inventory['redirect/data'] = {'kind': 'regular', 'mode': 0o100600, 'uid': os.getuid(), 'gid': os.getgid(),
                                      'bytes': 0, 'sha256': '0' * 64, 'mtime_ns': 0}
        with self.assertRaises(Exception):native.copy_filesystem(source, self.root / 'target', inventory)
        self.assertEqual(list(outside.iterdir()), [])

    def test_modified_source_file_is_not_copied_as_verified(self):
        source = self.root / 'source';source.mkdir();(source / 'data').write_bytes(b'before')
        inventory = native.filesystem_inventory(source)
        (source / 'data').write_bytes(b'after')
        with self.assertRaisesRegex(native.OwnershipError, 'changed'):
            native.copy_filesystem(source, self.root / 'target', inventory)

    def test_extended_attributes_are_not_silently_discarded(self):
        source = self.root / 'source';source.mkdir();(source / 'data').write_bytes(b'owned')
        with mock.patch.object(native.os, 'listxattr', return_value=['user.extra']):
            with self.assertRaisesRegex(InvalidState, 'attributes, ACLs'):
                native.filesystem_inventory(source)

    def test_early_ctty_rejects_missing_or_different_leader(self):
        graph = {'processes': [{'virtual_pid': 1, 'sid': 1, 'pty': None, 'role': 'tmux'},
                              {'virtual_pid': 2, 'sid': 2, 'pty': 'pty:0', 'role': 'bash'},
                              {'virtual_pid': 3, 'sid': 2, 'pty': 'pty:0', 'role': 'nano'}]}
        with mock.patch.object(native, 'validate_graph'):
            self.assertEqual(native.validate_ctty(graph)['status'], 'EXPLICIT_SOURCE_CTTY_GRAPH_VERIFIED')
            bad = copy.deepcopy(graph);bad['processes'][2]['pty'] = 'pty:1'
            with self.assertRaisesRegex(native.OwnershipError, 'identical member ctty'):native.validate_ctty(bad)
            bad = copy.deepcopy(graph);bad['processes'][2]['sid'] = 999
            with self.assertRaises(native.OwnershipError):native.validate_ctty(bad)

    def test_successful_restore_without_independent_semantics_is_not_verified(self):
        source = mock.Mock(case=self.root / 'source')
        clone = mock.Mock(case=self.root / 'clone')
        with mock.patch.object(native, 'snapshot_owned'), mock.patch.object(native, 'restore_owned', return_value=clone):
            with self.assertRaisesRegex(native.OwnershipError, 'verification failed'):
                native.qualify_roundtrip(source, self.root / 'checkpoint', {}, runtime_dir=self.root,
                                        verifier=lambda _: {'status': 'CRIU_EXIT_ZERO'})
        clone.stop.assert_called_once()
        self.assertFalse((self.root / 'checkpoint/qualification.json').exists())


if __name__ == '__main__':unittest.main()
