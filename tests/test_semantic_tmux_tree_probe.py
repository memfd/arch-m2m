"""The final readback must compare cell payloads and consume both stream tails."""
import contextlib
import io
import os
import sys
from types import SimpleNamespace
from unittest import mock
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('semantic_tree_probe',
    Path(__file__).parent / 'integration' / 'semantic_tree_probe.py')
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)


class GridReadbackTests(unittest.TestCase):
    def comparison(self, left, right):
        with tempfile.TemporaryDirectory() as temporary:
            readers = []
            for number, rows in enumerate([left, right]):
                writer = PROBE.ArchiveWriter(Path(temporary) / str(number))
                writer.add_jsonl('grid.jsonl.gz', iter(rows)); writer.finish({'purpose': 'public-unit-test'})
                readers.append(PROBE.ArchiveReader(writer.path))
            return PROBE.compare_grid_streams(readers[0], 'grid.jsonl.gz', readers[1], 'grid.jsonl.gz')

    def test_cell_difference_is_not_hidden_by_identical_grid_metadata(self):
        left = [{'record': 'grid', 'sx': 80}, {'record': 'row', 'cells': PROBE.blob(b'public A')}]
        right = [left[0], {'record': 'row', 'cells': PROBE.blob(b'public B')}]
        result = self.comparison(left, right)
        self.assertFalse(result['grid_equal'])
        self.assertEqual(result['differing_grid_records'], [1])

    def test_missing_or_extra_tail_is_not_hidden_by_zip(self):
        short = [{'record': 'grid', 'sx': 80}]
        long = short + [{'record': 'row', 'cells': PROBE.blob(b'public')}]
        for left, right in [(short, long), (long, short)]:
            result = self.comparison(left, right)
            self.assertFalse(result['grid_equal'])
            self.assertEqual(result['grid_records'], 2)

    def test_run_reports_comparison_before_returning_failure(self):
        expected = {role: {'equal': True} for role in ['tmux', 'parent', 'prompt', 'nano', 'resources']}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = SimpleNamespace(case=root)
            for comparison, status in ((expected, 0), ({**expected, 'nano': {'equal': False}}, 1), ({}, 1)):
                with self.subTest(status=status), mock.patch.object(PROBE, 'BASE', root), \
                        mock.patch.object(PROBE.os, 'readlink', return_value='/usr/bin/python3'), \
                        mock.patch.object(PROBE, 'build_helper'), \
                        mock.patch.object(PROBE, 'make_source', return_value=(case, root)), \
                        mock.patch.object(PROBE, 'make_target', return_value=(case, root, {})), \
                        mock.patch.object(PROBE, 'compare_bundles', return_value=comparison), \
                        mock.patch.object(sys, 'argv', ['probe', 'run', '--allow-owned-lab', '--debug', 'debug']), \
                        contextlib.redirect_stdout(io.StringIO()):
                    previous = os.umask(0o077)
                    try:
                        self.assertEqual(PROBE.main(), status)
                    finally:
                        os.umask(previous)
                    report = PROBE.read(root / 'latest-tree-probe.json')
                    self.assertEqual(report['comparison'], comparison)
                    self.assertEqual(report['status'], 'SEMANTIC_TREE_VERIFIED' if status == 0 else 'SEMANTIC_TREE_MISMATCH')

    def test_complete_equal_stream(self):
        rows = [{'record': 'grid', 'sx': 80}, {'record': 'row', 'cells': PROBE.blob(b'public')}]
        self.assertEqual(self.comparison(rows, rows), {
            'grid_equal': True, 'grid_records': 2, 'differing_grid_records': []})


if __name__ == '__main__': unittest.main()
