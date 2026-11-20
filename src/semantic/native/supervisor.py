#!/usr/bin/python3 -I
"""Fresh native PID1 after the temporary constructor has detached and sealed."""
import hashlib
import json
import os
from pathlib import Path
import signal
import sys


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def reap(signum=None, frame=None):
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
            if not pid:
                return
        except ChildProcessError:
            return


def main():
    assert os.getuid() == 0 and os.getpid() == 1
    case = Path(sys.argv[1])
    assert case.is_absolute() and case.resolve(strict=True) == case
    assert (case / 'CONSTRUCTOR_OWNER').read_text() == 'semantic-native-constructor-v1\n'
    signal.signal(signal.SIGCHLD, reap)
    reap()
    record = {'status': 'FRESH_NATIVE_SUPERVISOR_RUNNING',
              'script': str(Path(__file__).resolve()), 'script_sha256': digest(__file__),
              'exe_sha256': digest('/proc/self/exe'),
              'pid_namespace': os.readlink('/proc/self/ns/pid'),
              'mount_namespace': os.readlink('/proc/self/ns/mnt'),
              'time_namespace': os.readlink('/proc/self/ns/time'),
              'source_registers_or_machine_code_imported': False}
    output = case / 'handoff-ready.json'
    fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(record, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    while True:
        signal.pause()


if __name__ == '__main__':
    main()
