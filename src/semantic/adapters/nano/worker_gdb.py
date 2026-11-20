"""GDB entry point for one parent-authorized fresh Nano target (MIT)."""
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import stat
import sys

import gdb

module = os.environ['SEMANTIC_NANO_MODULE']
assert re.fullmatch(r'(?:semantic\.adapters\.)?nano', module)
sys.path.insert(0, os.environ['SEMANTIC_NANO_CODE_ROOT'])
adapter = importlib.import_module(module + '.adapter')
driver = importlib.import_module(module + '.driver')
transport = importlib.import_module(module + '.gdb_transport')
run = Path(os.environ['SEMANTIC_NANO_RUN'])
adapter.need(run.is_absolute() and run.resolve(strict=True) == run and run.is_dir(), 'Unsafe Nano worker directory')
adapter.need(run.stat().st_uid == os.geteuid() and not stat.S_IMODE(run.stat().st_mode) & 0o077,
             'Nano worker directory must be private')


def read(name):
    path = run / name
    info = path.lstat()
    adapter.need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                 'Nano worker input is not a private regular file')
    return json.loads(path.read_text())


permit = read('permit.json')
authorized = read('parent-authorized.json')
adapter.need(permit['schema'] == 1 and authorized == {'nonce': permit['nonce'], 'identity': permit['identity']},
             'Nano parent authorization differs')
code = Path(__file__).resolve().parent
adapter.need(set(permit['code_sha256']) == set(driver.CODE_FILES), 'Nano worker code membership differs')
for name, expected in permit['code_sha256'].items():
    adapter.need(driver.sha(code / name) == expected, 'Nano worker source changed')
guard = driver.WorkerGuard(permit, run, int(os.environ['SEMANTIC_NANO_PIDFD']))
guard.assert_fresh()
state, context = read('state.json'), read('context.json')
plan = adapter.build_plan(state, context)
gdb.execute('set confirm off')
gdb.execute('set pagination off')
gdb.execute('set auto-load off')
gdb.execute('set debuginfod enabled off')
gdb.execute('attach %d' % guard.pid, to_string=True)
attached = True
try:
    guard.assert_fresh()
    executable = os.stat('/proc/%d/exe' % guard.pid)
    mappings = []
    for line in Path('/proc/%d/maps' % guard.pid).read_text().splitlines():
        fields = line.split()
        major, minor = (int(x, 16) for x in fields[3].split(':'))
        if (fields[2] == '00000000' and int(fields[4]) == executable.st_ino and
                (major, minor) == (os.major(executable.st_dev), os.minor(executable.st_dev))):
            mappings.append(int(fields[0].split('-')[0], 16))
    adapter.need(len(mappings) == 1, 'Nano target executable base is ambiguous')

    def begin():
        driver.write_json(run / 'worker-started', {'nonce': permit['nonce'], 'pid': guard.pid})

    target = transport.GdbNanoTarget(gdb, guard, mappings[0], begin_import=begin)
    result = adapter.apply_plan(plan, target)
    driver.write_json(run / 'result.json', result)
finally:
    if attached:
        gdb.execute('detach', to_string=True)
