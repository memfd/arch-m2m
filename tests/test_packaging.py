# SPDX-License-Identifier: MIT
"""Packaging regressions: no root, network, pacman or managed state needed."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


dist = module('packaging_dist', 'scripts/make_dist.py')
stage = module('packaging_stage', 'scripts/package_stage.py')
aur = module('packaging_aur', 'packaging/aur/generate.py')


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='arch-m2m-packaging-test-')
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.fixture = self.directory / 'source'
        (self.fixture / 'src').mkdir(parents=True)
        version = (ROOT / 'VERSION').read_text()
        (self.fixture / 'VERSION').write_text(version)
        (self.fixture / 'LICENSE').write_text('MIT fixture\n')
        (self.fixture / 'Makefile').write_text('all:\n\ttrue\n')
        (self.fixture / 'src/example.py').write_text('print("synthetic source")\n')
        (self.fixture / 'profiles').mkdir()
        (self.fixture / 'src/runtime').mkdir()
        runtime = self.fixture / 'src/runtime/sample.py'
        runtime.write_text('sample = True\n')
        profile = {'toolkit_files': {'sample.py': hashlib.sha256(runtime.read_bytes()).hexdigest()}}
        (self.fixture / 'profiles/runtime-sources.sha256.json').write_text(json.dumps(profile))
        abi = {'architecture': 'x86_64', 'backend': 'criu', 'hardware_independent': False,
               'requires_validated_seed_checkpoint': True, 'elf_files': {}}
        (self.fixture / 'profiles/arch-x86_64-20261116.json').write_text(json.dumps(abi))
        (self.fixture / 'packaging/aur').mkdir(parents=True)
        shutil.copyfile(ROOT / 'packaging/aur/PKGBUILD.in', self.fixture / 'packaging/aur/PKGBUILD.in')
        self.inventory_fixture()
        self.enterContext(mock.patch.object(aur, 'ROOT', self.fixture))

    def inventory_fixture(self):
        names = {p.relative_to(self.fixture).as_posix() for p in self.fixture.rglob('*') if p.is_file()}
        (self.fixture / 'SOURCE-FILES').write_text('\n'.join(sorted(names | {'SOURCE-FILES'})) + '\n')


    def archive(self, output='dist'):
        with mock.patch.object(dist, 'ROOT', self.fixture), mock.patch.dict(os.environ, {'SOURCE_DATE_EPOCH': '1234567890'}):
            result = dist.make_archive(self.directory / output)
        return Path(result['archive'])

    def test_source_archive_is_reproducible_and_normalized(self):
        first = self.archive('a')
        os.utime(self.fixture / 'src/example.py', (100, 100))
        second = self.archive('b')
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with tarfile.open(first) as archive:
            members = archive.getmembers()
            self.assertTrue(all(m.uid == m.gid == 0 and m.mtime == 1234567890 for m in members))
            self.assertTrue(all(not m.issym() and '..' not in Path(m.name).parts for m in members))

    def test_private_artifact_or_symlink_is_not_archived(self):
        path = self.fixture / 'src/pages-1.img'
        path.write_bytes(b'not a real checkpoint')
        with self.assertRaisesRegex(ValueError, 'private payload'):
            self.archive()
        path.unlink()
        path = self.fixture / 'src/linked.py'
        path.symlink_to('/etc/passwd')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.archive()

    def test_top_level_symlink_and_disguised_binary_are_rejected(self):
        readme = self.fixture / 'README.md'
        readme.symlink_to('/etc/passwd')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.archive()
        readme.unlink()
        disguised = self.fixture / 'src/data.txt'
        disguised.write_bytes(b'\x7fELF synthetic only')
        self.inventory_fixture()
        with self.assertRaisesRegex(ValueError, 'Binary payload'):
            self.archive()

    def test_release_membership_applies_to_checkout_and_unpacked_tarball(self):
        archive = self.archive()
        with tarfile.open(archive) as src:
            src.extractall(self.directory / 'extracted', filter='data')
        unpacked, = (self.directory / 'extracted').iterdir()
        with mock.patch.object(dist, 'ROOT', unpacked), mock.patch.dict(os.environ, {'SOURCE_DATE_EPOCH': '1234567890'}):
            rebuilt = Path(dist.make_archive(self.directory / 'rebuilt')['archive'])
            self.assertEqual(rebuilt.read_bytes(), archive.read_bytes())
            (unpacked / 'src/local-notes.txt').write_text('unreviewed')
            with self.assertRaisesRegex(ValueError, 'membership'):
                dist.make_archive(self.directory / 'unknown')
        subprocess.run(['git', 'init', '-q', str(self.fixture)], check=True)
        subprocess.run(['git', '-C', str(self.fixture), 'add', '.'], check=True)
        self.archive('tracked')
        (self.fixture / 'src/local-notes.txt').write_text('not staged')
        # A local, unstaged edit of the inventory cannot admit an untracked file.
        listing = self.fixture / 'SOURCE-FILES'
        listing.write_text('\n'.join(sorted(listing.read_text().splitlines() + ['src/local-notes.txt'])) + '\n')
        with self.assertRaisesRegex(ValueError, 'Git index differs'):
            self.archive('untracked')

    def test_local_and_release_recipe_refuse_unreviewed_archive_bytes(self):
        archive = self.archive()
        # A previously packaged file must match the reviewed release checkout.
        (self.fixture / 'src/example.py').write_text('print("different revision")\n')
        for local in (True, False):
            with self.subTest(local=local), self.assertRaisesRegex(ValueError, 'differs from reviewed file'):
                aur.generate(archive, self.directory / 'refused', local=local)
        self.assertFalse((self.directory / 'refused').exists())

    def test_recipe_generation_rejects_extra_members_in_prebuilt_archive(self):
        clean = self.archive()
        directory = self.directory / 'foreign'
        directory.mkdir()
        modified = directory / clean.name
        with tarfile.open(clean, 'r:gz') as src, tarfile.open(modified, 'w:gz') as dst:
            for member in src:
                dst.addfile(member, src.extractfile(member) if member.isfile() else None)
            extra = tarfile.TarInfo(clean.name.removesuffix('.tar.gz') + '/src/local-notes.txt')
            data = b'ordinary unreviewed notes'
            extra.size = len(data)
            dst.addfile(extra, io.BytesIO(data))
        with self.assertRaisesRegex(ValueError, 'membership mismatch'):
            aur.generate(modified, self.directory / 'refused', local=False)
        self.assertFalse((self.directory / 'refused').exists())

    def test_actual_release_targets_share_repository_policy(self):
        # Exercise actual release entry points on a disposable committed set.
        test_root = self.directory / 'tree'
        for name in (ROOT / 'SOURCE-FILES').read_text().splitlines():
            source, copied = ROOT / name, test_root / name
            copied.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, copied)
        subprocess.run(['make', 'dist'], cwd=test_root, check=True, capture_output=True)
        original, = (test_root / 'dist').glob('*.tar.gz')
        original_bytes = original.read_bytes()
        for target, extra in [('dist', 'src/owner.json'), ('aur-local', 'src/.env'), ('aur-release', 'src/local-notes.txt')]:
            with self.subTest(target=target):
                file = test_root / extra
                file.write_text('synthetic private data')
                result = subprocess.run(['make', target], cwd=test_root, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(extra, result.stdout + result.stderr)
                self.assertEqual(original.read_bytes(), original_bytes)
                self.assertFalse((test_root / 'dist/local-aur').exists())
                self.assertFalse((test_root / 'dist/aur-release').exists())
                file.unlink()

    def test_installation_preserves_runtime_and_has_no_state_payload(self):
        target = self.directory / 'stage'
        actual, paths = stage.install(str(target), '/usr')
        self.assertEqual(actual, target)
        self.assertTrue(all(p.is_relative_to(target / 'usr') for p in paths))
        for forbidden in ['srv', 'usr/local', 'var', 'etc', 'root']:
            self.assertFalse((target / forbidden).exists(), forbidden)
        for name in stage.MANPAGES:
            self.assertTrue((target / 'usr/share/man' / ('man' + name[-1]) / name).is_file())
        installed = target / 'usr/lib/arch-m2m/runtime'
        for original in (ROOT / 'src/runtime').iterdir():
            if original.is_file():
                self.assertEqual(original.read_bytes(), (installed / original.name).read_bytes())
        self.assertEqual((target / 'usr/bin/arch-m2m').stat().st_mode & 0o777, 0o755)
        self.assertEqual((installed / 'host_restore_hook.py').stat().st_mode & 0o777, 0o755)
        semantic = target / 'usr/lib/arch-m2m/semantic'
        for relative in ['archive.py', 'backend.py', 'linux.py', 'native/pid_factory.c',
                         'native/trace_injection.h', 'native/supervisor.py',
                         'adapters/bash/abi/layouts.json', 'adapters/bash/import_worker.gdb.py',
                         'adapters/bash/heap_loader.c', 'adapters/tmux/native_import.gdb.py',
                         'adapters/tmux/profile38.json', 'adapters/tmux/grid_native.c',
                         'adapters/nano/layout.json', 'adapters/nano/boundary-layout.json',
                         'adapters/nano/worker_gdb.py']:
            self.assertEqual((semantic / relative).read_bytes(), (ROOT / 'src/semantic' / relative).read_bytes())
        self.assertFalse(list(semantic.rglob('__pycache__')))
        self.assertFalse((semantic / 'adapters/nano/live_probe.py').exists())
        self.assertTrue((target / 'usr/share/licenses/arch-m2m/TMUX-ISC').is_file())

    def test_migration_and_native_commands_use_independent_argument_parsers(self):
        command = [sys.executable, '-I', str(ROOT / 'src/launcher/entrypoint.py')]
        help_cases = {
            ('capture', '--help'): '--output',
            ('restore', '--help'): '--tmux-debug',
            ('native', 'restore', '--help'): '--use',
            ('native', 'init', '--help'): '--criu-runtime',
            ('--help',): 'native',
            ('--version',): 'arch-m2m ' + (ROOT / 'VERSION').read_text().strip(),
        }
        for arguments, expected in help_cases.items():
            with self.subTest(arguments=arguments):
                output = subprocess.check_output([*command, *arguments], text=True)
                self.assertIn(expected, output)

    def test_documentation_links_and_language_pairs_in_installation_and_source_archive(self):
        target = self.directory / 'documentation-stage'
        stage.install(str(target), '/usr')
        documentation = target / 'usr/share/doc/arch-m2m'
        archive_path = Path(dist.make_archive(self.directory / 'release')['archive'])
        with tarfile.open(archive_path) as archive:
            top = archive.getmembers()[0].name
            files = {member.name.removeprefix(top + '/') for member in archive if member.isfile()}
        self.assertEqual({p.relative_to(ROOT).as_posix() for p in dist.sources() if p.suffix == '.md'},
                         {p.relative_to(documentation).as_posix() for p in documentation.rglob('*.md')})
        for page in documentation.rglob('*.md'):
            with self.subTest(page=page.relative_to(documentation)):
                relative = page.relative_to(documentation)
                self.assertIn(relative.as_posix(), files)
                self.assertEqual(page.read_bytes(), (ROOT / relative).read_bytes())
                name = page.stem
                peer = (name[:-3] if name.endswith('-ru') else name + '-ru') + '.md'
                links = re.findall(r'\]\(([^ )]+)\)', page.read_text())
                self.assertIn(peer, links)
                for link in links:
                    path = link.partition('#')[0]
                    if not path or '://' in path:
                        continue
                    destination = (page.parent / path).resolve()
                    self.assertTrue(destination.is_relative_to(documentation) and destination.is_file(), link)
                    self.assertIn(destination.relative_to(documentation).as_posix(), files)

    def test_local_metadata_uses_real_hash_and_local_source(self):
        archive = self.archive()
        output = self.directory / 'local'
        result = aur.generate(archive, output, local=True)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertEqual(result['sha256'], digest)
        self.assertEqual((output / archive.name).read_bytes(), archive.read_bytes())
        self.assertIn('\tsha256sums = ' + digest, (output / '.SRCINFO').read_text())
        self.assertIn('\tsource = ' + archive.name, (output / '.SRCINFO').read_text())
        self.assertNotIn('\turl = ', (output / '.SRCINFO').read_text())
        self.assertIn('\tlicense = ISC\n', (output / '.SRCINFO').read_text())
        for dependency in aur.OPTDEPENDS:
            self.assertIn('\toptdepends = ' + dependency + '\n', (output / '.SRCINFO').read_text())
        self.assertTrue((output / 'LOCAL_BUILD_ONLY').is_file())
        subprocess.run(['/bin/bash', '-n', str(output / 'PKGBUILD')], check=True)

    def test_release_requires_real_urls_and_maintainer(self):
        archive = self.archive()
        output = self.directory / 'release'
        for source in ['', 'https://example.com/source.tar.gz', 'https://github.com/YOURNAME/repo/archive.tar.gz',
                       'http://codeberg.org/a/b.tar.gz', 'https://user:secret@codeberg.org/a/b.tar.gz']:
            with self.subTest(source=source), self.assertRaises(ValueError):
                aur.generate(archive, output, source_url=source, project_url='https://codeberg.org/fixture-team/project', maintainer='Fixture builder')
        self.assertFalse(output.exists())
        report = aur.generate(archive, output,
                              source_url='https://codeberg.org/fixture-team/project/releases/download/v0.1.0/source.tar.gz',
                              project_url='https://codeberg.org/fixture-team/project', maintainer='Fixture builder')
        self.assertFalse(report['published'])
        self.assertFalse((output / archive.name).exists())
        self.assertIn('\turl = https://codeberg.org/fixture-team/project', (output / '.SRCINFO').read_text())
        subprocess.run(['/bin/bash', '-n', str(output / 'PKGBUILD')], check=True)

    def test_release_does_not_overwrite_a_local_recipe(self):
        archive = self.archive()
        output = self.directory / 'local'
        aur.generate(archive, output, local=True)
        before = (output / 'PKGBUILD').read_bytes()
        with self.assertRaisesRegex(ValueError, 'different directory'):
            aur.generate(archive, output, source_url='https://codeberg.org/fixture-team/project/releases/source.tar.gz',
                         project_url='https://codeberg.org/fixture-team/project', maintainer='Fixture builder')
        self.assertEqual(before, (output / 'PKGBUILD').read_bytes())

    def test_source_archive_parent_traversal_is_rejected(self):
        archive = self.archive()
        with tarfile.open(archive, 'w:gz') as tar:
            member = tarfile.TarInfo('arch-m2m-' + (ROOT / 'VERSION').read_text().strip() + '/../escape')
            member.size = 1
            tar.addfile(member, io.BytesIO(b'x'))
        with self.assertRaisesRegex(ValueError, 'Unsafe source archive'):
            aur.generate(archive, self.directory / 'unsafe', local=True)


if __name__ == '__main__':
    unittest.main()
