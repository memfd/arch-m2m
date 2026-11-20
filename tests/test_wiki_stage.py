"""A Wiki export must use published page URLs while preserving local source links."""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import stage_wiki


class WikiExportTests(unittest.TestCase):
    def test_pages_and_artwork_travel_together(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / 'wiki'
            stage_wiki.stage('example/arch-m2m', out)
            self.assertIn('https://github.com/example/arch-m2m/wiki/Home-ru', (out / 'Home.md').read_text())
            self.assertIn('](Home-ru.md)', (stage_wiki.SOURCE / 'Home.md').read_text())
            pages = '\n'.join(p.read_text() for p in out.glob('*.md'))
            artwork = list((out / 'assets').glob('*.png'))
            self.assertGreaterEqual(len(artwork), 2)
            for figure in artwork:
                self.assertIn(f'https://raw.githubusercontent.com/wiki/example/arch-m2m/assets/{figure.name}', pages)
                self.assertEqual(figure.read_bytes(), (stage_wiki.SOURCE / 'assets' / figure.name).read_bytes())
            with self.assertRaises(FileExistsError):
                stage_wiki.stage('example/arch-m2m', out)


if __name__ == '__main__':
    unittest.main()
