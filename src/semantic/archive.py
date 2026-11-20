"""Immutable private directory bundles with bounded streaming JSONL sections."""
import gzip
import hashlib
import os
from pathlib import Path
import stat

from .codec import dumps, loads, require, SHA
from .errors import InvalidState

FORMAT = 'arch-m2m-semantic'
MAX_MANIFEST = 2 * 1024 * 1024
MAX_SECTION = 1024 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024 * 1024
MAX_LINE = 32 * 1024 * 1024
MAX_FILES = 4096


def relative_name(name):
    require(isinstance(name, str) and '\x00' not in name and '\\' not in name,
            'Invalid semantic section path')
    p = Path(name)
    require(name == p.as_posix() and not p.is_absolute() and p.parts and
            all(x not in ['', '.', '..'] for x in p.parts), 'Unsafe semantic section path')
    require(name != 'manifest.json', 'Manifest is not a data section')
    return p


def file_hash(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


class ArchiveWriter:
    def __init__(self, path):
        self.path = Path(path).absolute()
        require(self.path.resolve(strict=False) == self.path, 'Output path contains a symlink')
        self.path.mkdir(mode=0o700)  # Refuse replacement of all existing bundles.
        self.files = {}
        self.total = 0
        self.finished = False

    def _reserve(self, name):
        require(not self.finished, 'A finalized bundle is immutable')
        relative_name(name)
        require(name not in self.files and len(self.files) < MAX_FILES, 'Duplicate/too many sections')
        path = self.path / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return path

    def add_json(self, name, value):
        raw = dumps(value)
        require(len(raw) <= MAX_SECTION, 'JSON section exceeds bound')
        path = self._reserve(name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
        record = {'path': name, 'format': 'json', 'bytes': len(raw),
                  'sha256': hashlib.sha256(raw).hexdigest()}
        self._register(name, record)
        return dict(record)

    def add_jsonl(self, name, records):
        path = self._reserve(name)
        digest = hashlib.sha256()
        size = count = 0
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0) as zipped:
            for record in records:
                encoded = dumps(record) + b'\n'
                require(len(encoded) <= MAX_LINE, 'JSONL record exceeds bound')
                size += len(encoded)
                count += 1
                require(size <= MAX_SECTION and count <= 10_000_000, 'JSONL section exceeds bound')
                zipped.write(encoded)
                digest.update(encoded)
        entry = {'path': name, 'format': 'jsonl+gzip', 'bytes': size,
                 'sha256': digest.hexdigest(), 'records': count,
                 'stored_bytes': path.stat().st_size, 'stored_sha256': file_hash(path)}
        self._register(name, entry)
        return dict(entry)

    def _register(self, name, entry):
        self.total += entry['bytes']
        require(self.total <= MAX_TOTAL, 'Semantic bundle exceeds total bound')
        self.files[name] = entry

    def finish(self, description):
        require(not self.finished, 'Bundle already finalized')
        require(isinstance(description, dict) and not {'format', 'version', 'files'} & description.keys(),
                'Reserved manifest fields supplied')
        manifest = {'format': FORMAT, 'version': 1, 'files': self.files, **description}
        encoded = dumps(manifest)
        require(len(encoded) <= MAX_MANIFEST, 'Manifest exceeds bound')
        path = self.path / 'manifest.json'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        self.finished = True
        return manifest


class ArchiveReader:
    format = FORMAT

    def __init__(self, path):
        self.path = Path(path).absolute()
        require(self.path.resolve(strict=True) == self.path and self.path.is_dir(),
                'Bundle path must be a canonical directory')
        manifest = self._file('manifest.json')
        require(manifest.stat().st_size <= MAX_MANIFEST, 'Manifest exceeds bound')
        self.manifest = loads(manifest.read_bytes())
        require(isinstance(self.manifest, dict), 'Manifest must be a JSON object')
        require(self.manifest.get('format') == self.format
                and type(self.manifest.get('version')) is int and self.manifest['version'] == 1,
                'Unsupported semantic bundle format/version')
        files = self.manifest.get('files')
        require(isinstance(files, dict) and len(files) <= MAX_FILES, 'Invalid section inventory')
        self.files = files
        total = 0
        for name, record in files.items():
            relative_name(name)
            require(isinstance(record, dict) and record.get('path') == name, 'Section descriptor differs')
            require(record.get('format') in ['json', 'jsonl+gzip'], 'Unknown section encoding')
            require(type(record.get('bytes')) is int and 0 <= record['bytes'] <= MAX_SECTION,
                    'Section byte bound is invalid')
            require(isinstance(record.get('sha256'), str) and SHA.fullmatch(record['sha256']),
                    'Invalid section hash')
            total += record['bytes']
            file = self._file(name)
            if record['format'] == 'json':
                require(file.stat().st_size == record['bytes'] and file_hash(file) == record['sha256'],
                        'JSON section bytes differ')
            else:
                require(type(record.get('records')) is int and 0 <= record['records'] <= 10_000_000,
                        'JSONL record count invalid')
                require(file.stat().st_size == record.get('stored_bytes') and
                        file.stat().st_size <= MAX_SECTION and file_hash(file) == record.get('stored_sha256'),
                        'Compressed section bytes differ')
        require(total <= MAX_TOTAL, 'Semantic bundle exceeds total bound')
        actual = set()
        for directory, dirs, names in os.walk(self.path, followlinks=False):
            for name in dirs + names:
                file = Path(directory) / name
                require(not file.is_symlink(), 'Symlink in semantic bundle')
                if not file.is_dir():
                    require(stat.S_ISREG(file.stat().st_mode), 'Non-regular semantic bundle entry')
                    actual.add(str(file.relative_to(self.path)))
        require(actual == set(files) | {'manifest.json'}, 'Unlisted or missing semantic bundle files')

    def _file(self, name):
        path = self.path / name
        require(path.resolve(strict=True) == path, 'Section path contains a symlink')
        info = path.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'Section must be a single-link regular file')
        return path

    def read_json(self, name):
        record = self.files[name]
        require(record['format'] == 'json', 'Section is not JSON')
        with self._file(name).open('rb') as stream:
            require(os.fstat(stream.fileno()).st_size == record['bytes'], 'Section size changed during read')
            raw = stream.read(record['bytes'] + 1)
        require(len(raw) == record['bytes'] and hashlib.sha256(raw).hexdigest() == record['sha256'],
                'Section changed during read')
        return loads(raw)

    def iter_jsonl(self, name):
        record = self.files[name]
        require(record['format'] == 'jsonl+gzip', 'Section is not compressed JSONL')
        count = size = 0
        digest = hashlib.sha256()
        try:
            with self._file(name).open('rb') as raw, gzip.GzipFile(fileobj=raw, mode='rb') as stream:
                while True:
                    line = stream.readline(MAX_LINE + 1)
                    if not line:
                        break
                    require(len(line) <= MAX_LINE and line.endswith(b'\n'), 'Malformed or oversized JSONL record')
                    size += len(line)
                    count += 1
                    require(size <= record['bytes'] and count <= record['records'], 'Decompression exceeds declared bounds')
                    digest.update(line)
                    yield loads(line)
        except (OSError, EOFError) as error:
            raise InvalidState('Invalid compressed semantic section') from error
        require(size == record['bytes'] and count == record['records'] and digest.hexdigest() == record['sha256'],
                'Decompressed section integrity differs')

    def verify_all(self):
        for name, record in self.files.items():
            if record['format'] == 'json':
                self.read_json(name)
            else:
                for _ in self.iter_jsonl(name):
                    pass
        return {'status': 'SEMANTIC_CONTAINER_VERIFIED', 'sections': len(self.files),
                'bytes': sum(value['bytes'] for value in self.files.values()),
                'application_semantics_verified': False}
