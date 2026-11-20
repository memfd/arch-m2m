# SPDX-License-Identifier: MIT
"""Canonical byte values; arbitrary shell bytes never require UTF-8 decoding."""
import base64
import hashlib


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(data):
    return {'base64': base64.b64encode(data).decode('ascii'),
            'bytes': len(data), 'sha256': digest(data)}


def decoded(record):
    if not isinstance(record, dict) or set(record) != {'base64', 'bytes', 'sha256'}:
        raise ValueError('Invalid semantic byte record')
    data = base64.b64decode(record['base64'], validate=True)
    if len(data) != record['bytes'] or digest(data) != record['sha256']:
        raise ValueError('Semantic byte record length/hash differs')
    return data
