"""Private staging wire for the native grid bridge; portable input is JSONL."""
import gzip
import os
import struct
from pathlib import Path
from .state import unblob
from .validation import validate_rows


def write_native_grids(state, records, path):
    path = Path(path)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    order = []
    with os.fdopen(descriptor, 'wb') as raw, gzip.GzipFile(fileobj=raw, filename='', mode='wb', mtime=0) as output:
        output.write(b'TMX38S1\0' + struct.pack('<I', len(state['grids'])))
        for record in validate_rows(state, records):
            if record['record'] == 'grid':
                output.write(struct.pack('<10I', len(order), *[record[field] for field in
                    ['flags', 'sx', 'sy', 'hscrolled', 'hsize', 'hlimit', 'scroll_added', 'scroll_collected', 'scroll_generation']]))
                order.append(record['id'])
            elif record['record'] == 'row':
                output.write(struct.pack('<5I', *[record[field] for field in ['index', 'cellused', 'cellsize', 'flags', 'time']]))
                output.write(struct.pack('<4HB', *[record['osc133'][field] for field in
                    ['prompt_col', 'cmd_col', 'out_start_col', 'out_end_col', 'exit_status']]))
                cells = unblob(record['cells'])
                output.write(struct.pack('<I', len(cells)))
                output.write(cells)
    return order
