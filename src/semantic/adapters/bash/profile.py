# SPDX-License-Identifier: MIT
"""Exact generated ABI facts for the first native Bash adapter."""
import json
from pathlib import Path

ADAPTER = 'bash-5.3.20-readline-8.3.6'
ABI = Path(__file__).with_name('abi')
ELFS = {
    'bash': {'path': '/usr/bin/bash',
             'sha256': 'c14c8f498f3be96f076ceb07d65dba584a86dca3c86b5dce65ed0f6cae73358d'},
    'readline': {'path': '/usr/lib/libreadline.so.8.3',
                 'sha256': 'c55b53a98e218df23f2f90ca1015974e122be2ee1d5fc93db1cc097440699b65'},
}


def facts():
    return {name: json.loads((ABI / (name + '.json')).read_text())
            for name in ['layouts', 'symbols', 'functions', 'config_tables', 'globals']}
