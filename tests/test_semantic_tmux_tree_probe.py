"""The final readback must compare cell payloads and consume both stream tails."""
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

    def test_complete_equal_stream(self):
        rows = [{'record': 'grid', 'sx': 80}, {'record': 'row', 'cells': PROBE.blob(b'public')}]
        self.assertEqual(self.comparison(rows, rows), {
            'grid_equal': True, 'grid_records': 2, 'differing_grid_records': []})


if __name__ == '__main__': unittest.main()
