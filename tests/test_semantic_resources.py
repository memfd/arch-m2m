"""Resource plans are validated before target-side syscalls."""
import copy
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from semantic import resources
from semantic.codec import blob
from semantic.errors import InvalidState, OwnershipError


def fixture():
    def node(pid, role, parent, tty):
        caps = '000001ffffffffff'
        return {'id': 'process:' + str(pid), 'role': role, 'virtual_pid': pid, 'parent': parent,
                'sid': pid, 'pgid': pid, 'foreground_pgid': pid if tty else -1, 'pty': tty,
                'cwd': blob(b'/root'), 'argv': [blob(role.encode())], 'startup_environment': [],
                'exe_sha256': next(value[1] for value in resources.ROLES.values() if value[0] == role),
                'umask': 0o22, 'seccomp_mode': 0, 'rlimits': {str(i): [-1, -1] for i in range(16)},
                'nice': 0, 'scheduler': 0, 'scheduler_priority': 0, 'oom_score_adj': 0,
                'signal_masks': {name: '0000000000000000' for name in ['SigBlk', 'SigIgn', 'SigCgt']},
                'capabilities': {'CapInh': '0000000000000000', 'CapPrm': caps, 'CapEff': caps,
                                 'CapBnd': caps, 'CapAmb': '0000000000000000'},
                'descriptors': ([{'kind': 'null', 'access': 2, 'nonblocking': False, 'cloexec': False,
                                  'descriptor': n} for n in [0, 1, 2]] +
                                [{'kind': 'listener', 'access': 2, 'nonblocking': True, 'cloexec': True,
                                  'path': blob(b'/tmp/semantic/server.sock')},
                                 {'kind': 'pty-master', 'access': 2, 'nonblocking': True, 'cloexec': True,
                                  'pty': 'pty:0'}] if role == 'tmux' else
                                [{'kind': 'pty-slave', 'access': 2, 'nonblocking': False, 'cloexec': n == 255,
                                  'descriptor': n, 'pty': tty} for n in [0, 1, 2, 255]])}
    return {'schema': 2, 'root': 'process:101',
            'processes': [node(101, 'tmux', None, None), node(201, 'bash', 'process:101', 'pty:0')],
            'ptys': [{'id': 'pty:0', 'index': 0, 'geometry': {'rows': 24, 'cols': 80, 'xpixel': 0, 'ypixel': 0},
                      'termios': {'flags': [0, 0, 0, 0], 'line': 0, 'cc': blob(bytes(19))},
                      'foreground_pgid': 201, 'session': 201}],
            'files': [], 'clocks': {'monotonic_ns': 1_000_000, 'boottime_ns': 1_000_000}}


class ResourceValidation(unittest.TestCase):
    def test_valid_generated_resource_plan(self):
        graph = fixture()
        self.assertEqual(resources.validate_graph(graph), graph)

    def test_only_kernel_reported_disabled_seccomp_is_admitted(self):
        for record in ({'Seccomp': '1'}, {'Seccomp': '2', 'NoNewPrivs': '0'},
                       {'Seccomp': '0', 'Seccomp_filters': '1'}, {}):
            with self.subTest(record=record), self.assertRaisesRegex(InvalidState, 'seccomp'):
                resources.seccomp_mode(record)
        self.assertEqual(resources.seccomp_mode({'Seccomp': '0'}), 0)
        self.assertEqual(resources.seccomp_mode({'Seccomp': '0', 'Seccomp_filters': '0'}), 0)

    def test_frozen_capture_refuses_filtered_source_without_reading_application_memory(self):
        guard = types.SimpleNamespace(assert_quiescent=mock.Mock())
        with mock.patch.object(resources, 'stat', return_value={}), \
             mock.patch.object(resources, 'fields', return_value={'Seccomp': '2', 'NoNewPrivs': '0'}), \
             mock.patch.object(resources, 'descriptor_profile') as read_descriptors:
            with self.assertRaisesRegex(InvalidState, 'seccomp'):
                resources.capture_process(123, {123: guard})
            guard.assert_quiescent.assert_called_once()
            read_descriptors.assert_not_called()

    def test_resource_policy_required_for_restore_but_legacy_graph_can_be_inspected(self):
        graph = fixture()
        for node in graph['processes']:
            del node['seccomp_mode']
        graph['schema'] = 1
        self.assertIs(resources.validate_graph(graph, allow_unattested=True), graph)
        with self.assertRaisesRegex(InvalidState, 'lacks source seccomp evidence'):
            resources.validate_graph(graph)
        graph['schema'] = 2
        with self.assertRaisesRegex(InvalidState, 'incomplete'):
            resources.validate_graph(graph, allow_unattested=True)
        for invalid in (1, 2, False, None):
            graph = fixture()
            graph['processes'][0]['seccomp_mode'] = invalid
            with self.subTest(invalid=invalid), self.assertRaisesRegex(InvalidState, 'seccomp'):
                resources.validate_graph(graph)

    def test_filtered_target_refused_before_any_resource_write(self):
        graph = fixture()
        guards = {node['virtual_pid']: types.SimpleNamespace(pid=node['virtual_pid'],
                  exe_sha256=node['exe_sha256'], assert_unpublished_target=mock.Mock())
                  for node in graph['processes']}
        with mock.patch.object(resources, 'fields', side_effect=[{'Seccomp': '0'}, {'Seccomp': '2'}]), \
             mock.patch.object(resources.resource, 'prlimit') as limits:
            with self.assertRaisesRegex(InvalidState, 'seccomp'):
                resources.apply_kernel_resources(graph, guards)
            limits.assert_not_called()

    def test_unknown_resource_field_refused(self):
        graph = fixture();graph['processes'][0]['source_registers'] = {'rip': 1234}
        with self.assertRaises(InvalidState):resources.validate_graph(graph)

    def test_invalid_cwd_refused(self):
        for path in [b'/root/../etc', b'/root/a\0b', b'relative', b'/etc']:
            graph = fixture();graph['processes'][1]['cwd'] = blob(path)
            with self.subTest(path=path), self.assertRaises(InvalidState):resources.validate_graph(graph)

    def test_external_foreground_group_refused(self):
        graph = fixture();graph['ptys'][0]['foreground_pgid'] = 999
        with self.assertRaises(InvalidState):resources.validate_graph(graph)

    def test_invalid_geometry_refused(self):
        graph = fixture();graph['ptys'][0]['geometry']['cols'] = 0
        with self.assertRaises(InvalidState):resources.validate_graph(graph)

    def test_descriptor_data_cannot_select_an_unknown_kernel_object(self):
        graph = fixture();graph['processes'][0]['descriptors'] = [{'kind': 'network-connection'}]
        with self.assertRaises(InvalidState):resources.validate_graph(graph)

    def test_missing_descriptor_is_rejected(self):
        graph = fixture();graph['processes'][1]['descriptors'].pop()
        with self.assertRaises(InvalidState):resources.validate_graph(graph)

    def test_source_guard_cannot_mutate_kernel_resources(self):
        graph = fixture()
        good = types.SimpleNamespace(pid=101, exe_sha256=graph['processes'][0]['exe_sha256'],
                                     assert_unpublished_target=mock.Mock())
        source = types.SimpleNamespace(assert_unpublished_target=mock.Mock(side_effect=OwnershipError('source guard')))
        with mock.patch.object(resources.resource, 'prlimit') as limits:
            with self.assertRaisesRegex(OwnershipError, 'source guard'):
                resources.apply_kernel_resources(graph, {101: good, 201: source})
            limits.assert_not_called()

    def test_readback_detects_signal_and_terminal_changes(self):
        expected = fixture();actual = copy.deepcopy(expected)
        actual['processes'][1]['signal_masks']['SigIgn'] = '0000000000000001'
        actual['ptys'][0]['termios']['cc'] = blob(bytes([1]) + bytes(18))
        result = resources.compare_graphs(expected, actual)
        self.assertEqual(result['status'], 'RESOURCE_DIFFERENCES')
        self.assertIn('process:201.signal_masks', result['differences'])
        self.assertIn('ptys', result['differences'])

    def test_native_inherited_selinux_label_is_not_a_portable_file_field(self):
        label = b'unconfined_u:object_r:var_t:s0\0'
        with mock.patch.object(resources.os, 'listxattr', return_value=['security.selinux']), \
             mock.patch.object(resources.os, 'getxattr', return_value=label) as read:
            self.assertEqual(resources.native_security_xattrs(Path('/owned/file')), {'security.selinux': label})
            self.assertEqual(read.call_count, 2)

    def test_custom_label_and_other_xattrs_are_rejected(self):
        with mock.patch.object(resources.os, 'listxattr', return_value=['user.unmodelled']):
            with self.assertRaises(InvalidState):resources.native_security_xattrs(Path('/owned/file'))
        with mock.patch.object(resources.os, 'listxattr', return_value=['security.selinux']), \
             mock.patch.object(resources.os, 'getxattr', side_effect=[b'u:r:custom_t:s0\0', b'u:r:var_t:s0\0']):
            with self.assertRaises(InvalidState):resources.native_security_xattrs(Path('/owned/file'))


if __name__ == '__main__':unittest.main()
