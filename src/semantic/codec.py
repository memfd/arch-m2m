"""Canonical byte-preserving data encodings; no executable pickle or addresses."""
import base64
import hashlib
import json
import re

from .errors import InvalidState

ID = re.compile(r'[A-Za-z][A-Za-z0-9_.:/-]{0,159}\Z')
SHA = re.compile(r'[a-f0-9]{64}\Z')


def require(condition, message):
    if not condition:
        raise InvalidState(message)


def blob(data):
    require(isinstance(data, bytes), 'Byte blob requires bytes')
    return {'base64': base64.b64encode(data).decode('ascii'), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def unblob(value, maximum=64 * 1024 * 1024):
    require(isinstance(value, dict) and set(value) == {'base64', 'bytes', 'sha256'},
            'Invalid byte blob fields')
    require(type(value['bytes']) is int and 0 <= value['bytes'] <= maximum,
            'Byte blob exceeds its declared limit')
    require(isinstance(value['base64'], str) and len(value['base64']) <= 4 * ((maximum + 2) // 3),
            'Encoded byte blob exceeds limit')
    require(isinstance(value['sha256'], str) and SHA.fullmatch(value['sha256']), 'Invalid byte blob hash')
    try:
        raw = base64.b64decode(value['base64'], validate=True)
    except (ValueError, TypeError) as error:
        raise InvalidState('Invalid base64 byte blob') from error
    require(len(raw) == value['bytes'] and hashlib.sha256(raw).hexdigest() == value['sha256'],
            'Byte blob size or digest differs')
    return raw


def dumps(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'),
                      allow_nan=False).encode('ascii')


def loads(data):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'Duplicate JSON object key: ' + key)
            result[key] = value
        return result

    def constant(value):
        raise InvalidState('Nonfinite JSON number: ' + value)

    try:
        return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise InvalidState('Malformed semantic JSON') from error


def logical_id(value):
    require(isinstance(value, str) and ID.fullmatch(value) is not None,
            'Invalid logical object identifier')
    require(not value.lower().startswith('0x'), 'An object identifier cannot be a source address')
    return value


def validate_references(objects, roots):
    """Cycles and aliases are valid; dangling references are not."""
    require(isinstance(objects, dict) and len(objects) <= 2_000_000, 'Object table exceeds bound')
    for key in objects:
        logical_id(key)
    count = 0
    stack = [objects, roots]
    while stack:
        value = stack.pop()
        count += 1
        require(count <= 30_000_000, 'Object graph exceeds traversal bound')
        if isinstance(value, dict):
            if set(value) == {'ref'}:
                require(value['ref'] in objects, 'Dangling logical reference')
            else:
                stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
