#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare public GitHub Wiki pages in a new local directory."""
import argparse
from pathlib import Path
import re
import shutil

SOURCE = Path(__file__).resolve().parents[1] / 'docs/wiki'
# The wiki uses ordinary inline Markdown links and images. Leave external
# references and fragments on the current page intact.
LINK = re.compile(r'(\]\()([^\s()]+)(\))')


def stage(repository, output, source=SOURCE):
    parts = repository.split('/')
    if (len(parts) != 2 or any(not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*', part)
                               for part in parts) or parts[1].endswith('.git')):
        raise ValueError('Use the GitHub owner/repository name, without a URL or .git suffix')
    if output.resolve().is_relative_to(source.resolve()):
        raise ValueError('Choose a destination outside the wiki source')
    pages = sorted(source.glob('*.md'))
    if any(page.is_symlink() or not re.fullmatch(r'[\w-]+\.md', page.name) for page in pages):
        raise ValueError('Expected regular Wiki pages named with letters, digits, hyphens or underscores')
    if not (source / 'Home.md').is_file() or not (source / 'Home-ru.md').is_file():
        raise ValueError('Expected English and Russian Wiki home pages')
    assets = source / 'assets'
    if assets.is_symlink():
        raise ValueError('Wiki assets must be in the source tree')
    artwork = set()

    def replace(match):
        url = match[2]
        if url.startswith(('https://', 'http://', '#')):
            return match[0]
        path, mark, anchor = url.partition('#')
        if path in page_names:
            target = f'https://github.com/{repository}/wiki/{Path(path).stem}'
        elif (re.fullmatch(r'assets/[\w-]+\.png', path) and (source / path).is_file()
              and not (source / path).is_symlink()):
            figure = source / path
            drawing = figure.with_suffix('.dot')
            if drawing.is_symlink() or not drawing.is_file():
                raise ValueError('Missing editable source for ' + path)
            artwork.update((figure, drawing))
            target = f'https://raw.githubusercontent.com/wiki/{repository}/{path}'
        else:
            raise ValueError('Unknown relative Wiki link: ' + url)
        return match[1] + target + mark + anchor + match[3]

    page_names = {page.name for page in pages}
    rendered = {page.name: LINK.sub(replace, page.read_text(encoding='utf-8')) for page in pages}
    output.mkdir(parents=True, exist_ok=False)
    try:
        for name, content in rendered.items():
            (output / name).write_text(content, encoding='utf-8')
        (output / 'assets').mkdir()
        for asset in sorted(artwork):
            shutil.copyfile(asset, output / 'assets' / asset.name)
    except BaseException:
        shutil.rmtree(output)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True, metavar='OWNER/REPOSITORY')
    parser.add_argument('output', type=Path, help='New output directory outside docs/wiki')
    args = parser.parse_args()
    try:
        stage(args.repository, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f'wiki: {error}\n')
    print(f'Wiki prepared in {args.output}')
