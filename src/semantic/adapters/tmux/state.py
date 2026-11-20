"""Portable tmux value codecs. No pointer-sized process storage is serialized."""
import base64
import hashlib
import struct
from .memory import TmuxStateError, require

SCHEMA = 'tmux-native-semantic-v1'
CELL_HEADER = struct.Struct('<HBiiiBBI')


def blob(data):
    if data is None:
        return None
    require(isinstance(data, bytes), 'Byte string required')
    return {'base64': base64.b64encode(data).decode('ascii'), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def unblob(value, limit=128 * 1024 * 1024):
    if value is None:
        return None
    require(isinstance(value, dict) and set(value) == {'base64', 'bytes', 'sha256'}, 'Invalid byte value')
    require(type(value['bytes']) is int and 0 <= value['bytes'] <= limit, 'Byte value length bound')
    try:
        data = base64.b64decode(value['base64'], validate=True)
    except (ValueError, TypeError) as error:
        raise TmuxStateError('Invalid base64 byte value') from error
    require(len(data) == value['bytes'] and hashlib.sha256(data).hexdigest() == value['sha256'],
            'Byte value digest/length mismatch')
    return data


def encode_cell(cell):
    data = cell['data']
    require(isinstance(data, bytes) and len(data) <= 32, 'Cell UTF8 length bound')
    require(0 <= cell['width'] <= 255 and 0 <= cell['attr'] <= 65535 and 0 <= cell['flags'] <= 255,
            'Cell attribute bound')
    if cell['flags'] & 0x80:
        require(cell['width'] <= 32 and data == b' ' * cell['width'], 'Invalid native tab cell representation')
    else:
        require(cell['width'] <= 2, 'Cell width cannot be constructed by native tmux UTF8')
    require(cell.get('link', 0) == 0, 'Hyperlink cells require a hyperlink adapter')
    return CELL_HEADER.pack(cell['attr'], cell['flags'], cell['fg'], cell['bg'], cell['us'],
                            cell['width'], len(data), 0) + data


def decode_cells(data, count):
    require(type(count) is int and 0 <= count <= 65535, 'Grid row cell count bound')
    position = 0
    for _ in range(count):
        require(position + CELL_HEADER.size <= len(data), 'Truncated cell header')
        attr, flags, fg, bg, us, width, length, link = CELL_HEADER.unpack_from(data, position)
        position += CELL_HEADER.size
        require(length <= 32 and position + length <= len(data), 'Truncated cell bytes')
        require(link == 0, 'Hyperlink cells require a hyperlink adapter')
        if flags & 0x80:
            require(width <= 32 and data[position:position + length] == b' ' * width,
                    'Invalid native tab cell representation')
        else:
            require(width <= 2, 'Cell width cannot be constructed by native tmux UTF8')
        yield {'attr': attr, 'flags': flags, 'fg': fg, 'bg': bg, 'us': us,
               'width': width, 'link': link, 'data': data[position:position + length]}
        position += length
    require(position == len(data), 'Trailing bytes in canonical grid row')


def quote_word(data):
    require(isinstance(data, bytes) and b'\0' not in data, 'Invalid tmux command argument')
    return b"'" + data.replace(b"'", b"'\\''") + b"'"


def command_text(commands, depth=0):
    """Serialize dormant parsed commands; callers parse, never execute this text."""
    if commands is None:
        return b''
    require(depth <= 32 and isinstance(commands, list) and len(commands) <= 10000, 'Command nesting/count bound')

    def argument(value):
        require(set(value) in [{'string'}, {'commands'}], 'Unknown command value kind')
        if 'string' in value:
            return quote_word(unblob(value['string']))
        require(isinstance(value['commands'], list), 'Nested command arguments require a concrete list')
        return b'{ ' + command_text(value['commands'], depth + 1) + b' }'

    result = []
    for command in commands:
        require(set(command) == {'name', 'flags', 'arguments', 'group', 'list_group', 'parse_flags', 'file', 'line'},
                'Unknown parsed command field')
        require(all(type(command[field]) is int and 0 <= command[field] <= 0xffffffff
                    for field in ['group', 'list_group', 'parse_flags', 'line']), 'Command metadata bound')
        filename = unblob(command['file'])
        require(filename is None or b'\0' not in filename, 'Command filename contains NUL')
        name = unblob(command['name'], 1024)
        require(name and all(33 <= char <= 126 for char in name), 'Invalid command name')
        parts = [quote_word(name)]
        for flag in command['flags']:
            require(set(flag) == {'flag', 'count', 'flags', 'values'} and type(flag['flags']) is int and
                    flag['flags'] in [0, 1], 'Unknown argument flag metadata')
            require(type(flag['flag']) is int and 33 <= flag['flag'] <= 126, 'Invalid command flag')
            require(type(flag['count']) is int and 0 <= flag['count'] <= 1024, 'Command flag count bound')
            token = quote_word(b'-' + bytes([flag['flag']]))
            if flag['values']:
                for value in flag['values']:
                    parts.extend([token, argument(value)])
            else:
                parts.extend([token] * flag['count'])
        if command['arguments']:
            parts.append(b'--')
            parts.extend(argument(value) for value in command['arguments'])
        result.append(b' '.join(parts))
    return b' ; '.join(result)
