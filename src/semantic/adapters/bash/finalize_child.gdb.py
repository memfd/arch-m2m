# SPDX-License-Identifier: MIT
"""Restore historical parent data around an existing native foreground wait."""
import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import gdb

request_path = Path(os.environ['BASH_SEMANTIC_FINALIZE'])
request = json.loads(request_path.read_text())
sys.path.insert(0, request['python_root'])
from semantic.adapters.bash.profile import facts, ELFS
from semantic.adapters.bash.validate import validate_state
from semantic.adapters.bash.encoding import decoded

scratch = request_path.parent
prepared = Path(request['prepared'])
state = json.loads((prepared / 'state.json').read_text())
validate_state(state)
assert state['mode'] == 'foreground-child'
assert json.loads((prepared / 'import-report.json').read_text())['status'] == 'BASH_STATE_PREPARED_FOR_CHILD'
owner = request['target'];pid = owner['pid'];child = request['child']['pid']
proc = Path(f'/proc/{pid}')
metadata = facts();layouts = metadata['layouts'];symbols = metadata['symbols'];functions = metadata['functions']
phase = 'identity'


def statproc(number):
    fields = Path(f'/proc/{number}/stat').read_text().rsplit(')', 1)[1].split()
    return {'ppid': int(fields[1]), 'pgid': int(fields[2]), 'sid': int(fields[3]),
            'tty': int(fields[4]), 'foreground': int(fields[5]), 'start_ticks': fields[19], 'state': fields[0]}


try:
    assert not (scratch / 'finalize-report.json').exists() and not (scratch / 'finalize-error.json').exists()
    assert Path('/proc/sys/kernel/random/boot_id').read_text().strip() == owner['boot_id']
    parent_before = statproc(pid);child_before = statproc(child)
    assert parent_before['start_ticks'] == owner['start_ticks'] and child_before['start_ticks'] == request['child']['start_ticks']
    assert child_before['ppid'] == pid and child_before['pgid'] == child and parent_before['foreground'] == child
    assert child_before['sid'] == parent_before['sid'] and child_before['tty'] == parent_before['tty'] != 0
    assert int((proc / 'syscall').read_text().split()[0]) == 61
    assert os.readlink(proc / 'ns/pid') == owner['pid_namespace'] == os.readlink('/proc/self/ns/pid')
    assert os.readlink(proc / 'ns/mnt') == owner['mount_namespace'] == os.readlink('/proc/self/ns/mnt')
    for module, spec in ELFS.items():
        with open(spec['path'], 'rb') as stream:
            assert hashlib.file_digest(stream, 'sha256').hexdigest() == spec['sha256']
    with Path(f'/proc/{child}/exe').open('rb') as stream:
        assert hashlib.file_digest(stream, 'sha256').hexdigest() == request['child']['exe_sha256']
    for setting in ['confirm off', 'pagination off', 'auto-load off', 'debuginfod enabled off']:
        gdb.execute('set ' + setting)
    gdb.execute(f'attach {pid}', to_string=True)
    inferior = gdb.selected_inferior()
    maps = (proc / 'maps').read_text().splitlines();bases = {}
    for module, spec in ELFS.items():
        rows = [int(line.split('-')[0], 16) for line in maps
                if line.split()[2] == '00000000' and line.split()[-1] == spec['path']]
        assert len(rows) == 1;bases[module] = rows[0]

    def symbol(name):
        for module in ['bash', 'readline']:
            if name in symbols[module]:
                rows = symbols[module][name];assert len(rows) == 1
                return bases[module] + rows[0][0], rows[0][1]
        raise ValueError('Unknown global ' + name)

    def scalar(name):
        address, size = symbol(name)
        return int.from_bytes(inferior.read_memory(address, size), 'little')

    def putscalar(name, value):
        address, size = symbol(name)
        inferior.write_memory(address, (value & ((1 << (size * 8)) - 1)).to_bytes(size, 'little'))

    def info(typ, name):
        return next(f for f in layouts[typ]['fields'] if f['name'] == name)

    def field(address, typ, name):
        f = info(typ, name)
        return int.from_bytes(inferior.read_memory(address + f['bitpos'] // 8, f['size']), 'little')

    def putfield(address, typ, name, value):
        f = info(typ, name);assert f['type_code'] != 1
        inferior.write_memory(address + f['bitpos'] // 8,
                              (value & ((1 << (f['size'] * 8)) - 1)).to_bytes(f['size'], 'little'))

    def cstring(address):
        if not address:return None
        out = bytearray()
        while len(out) < 16 * 1024 * 1024:
            raw = bytes(inferior.read_memory(address + len(out), min(4096 - (address + len(out)) % 4096, 4096)))
            marker = raw.find(b'\0')
            if marker >= 0:return bytes(out) + raw[:marker]
            out += raw
        raise ValueError('Target string exceeds bound')

    def function(name):
        candidates = {bases[module] + value for module, table in functions.items() for value in table.get(name, [])}
        assert len(candidates) == 1;return candidates.pop()

    def invoke(name, signature, args):
        return int(gdb.parse_and_eval('((%s)%d)(%s)' % (signature, function(name), args)))

    objects = state['process']['objects']
    plan = json.loads((prepared / 'plan.json').read_text())
    allocations = json.loads((prepared / 'target-addresses.json').read_text())['objects']
    assert len(allocations) == plan['object_count']
    heap = (prepared / 'heap.bin').read_bytes()
    assert hashlib.sha256(heap).hexdigest() == plan['heap_sha256']
    records = [];offset = 16
    for size in plan['object_sizes']:
        assert struct.unpack_from('<Q', heap, offset)[0] == size;offset += 8
        records.append(bytearray(heap[offset:offset + size]));offset += size
    for index, where, target in plan['relocations']:
        if isinstance(target, dict):
            description = plan['external_functions'][target['external']];module = description['module']
            candidates = {bases[module] + rva for name in description['symbols'] for rva in functions[module].get(name, [])}
            assert len(candidates) == 1;address = candidates.pop()
        else:address = allocations[target]
        struct.pack_into('<Q', records[index], where, address)
    def source_text(reference):
        if reference is None:return None
        obj = objects[reference]
        return decoded(obj['storage'])[:obj['cstring_length']]

    def history_content():
        result = [];length = scalar('history_length');pointer = scalar('the_history')
        assert length == state['process']['history']['length']
        for index in range(length):
            entry = int.from_bytes(inferior.read_memory(pointer + index * 8, 8), 'little')
            result.append((cstring(field(entry, 'HIST_ENTRY', 'line')), cstring(field(entry, 'HIST_ENTRY', 'timestamp'))))
        return result

    h = state['process']['history'];entries = objects[h['entries']]['items'] if h['entries'] else []
    expected_history = [(source_text(objects[ref]['line']), source_text(objects[ref]['timestamp'])) for ref in entries]
    assert history_content() == expected_history, 'Native child launch changed user history'
    js, _ = symbol('js');capacity = field(js, 'struct jobstats', 'j_jobslots');jobs = scalar('jobs')
    assert 0 < capacity < 100000
    occupied = [(slot, int.from_bytes(inferior.read_memory(jobs + slot * 8, 8), 'little')) for slot in range(capacity)]
    occupied = [(slot, pointer) for slot, pointer in occupied if pointer]
    assert len(occupied) == 1 and occupied[0][0] == 0
    job = occupied[0][1];process = field(job, 'JOB', 'pipe')
    assert field(process, 'PROCESS', 'next') == process and field(process, 'PROCESS', 'pid') == child
    assert field(process, 'PROCESS', 'running') == 1 and field(job, 'JOB', 'state') == 1
    assert field(job, 'JOB', 'pgrp') == child
    assert all(field(job, 'JOB', name) == 0 for name in ['deferred', 'j_cleanup', 'cleanarg'])
    command = scalar('currently_executing_command')
    assert command and field(command, 'COMMAND', 'type') == 4 and field(command, 'COMMAND', 'redirects') == 0
    assert scalar('executing') == scalar('waiting_for_child') == scalar('rl_done') == 1
    native_identity = (jobs, job, process, command, capacity, field(process, 'PROCESS', 'flags'), field(job, 'JOB', 'flags'))
    source_jobs = state['process']['shell_graph']['jobs']
    source_job = objects[state['foreground_job']['job_ref']]['fields']
    source_process = objects[state['foreground_job']['process_ref']]['fields']
    for name in ['j_lastmade', 'j_lastasync']:
        assert field(js, 'struct jobstats', name) == (job if source_jobs[name] == state['foreground_job']['job_ref'] else 0)
    phase = 'restoring_historical_parent_data'
    for name in ['shell_variables', 'global_variables']:
        reference = state['process']['shell_graph']['variable_contexts'][name]
        putscalar(name, allocations[plan['object_ids'][reference]])
    for name, reference in state['extension']['environment_roots'].items():
        putscalar(name, allocations[plan['object_ids'][reference]] if reference else 0)
    for name, value in source_jobs.items():
        if type(value) is int and name != 'j_jobslots':putfield(js, 'struct jobstats', name, value)
    putfield(process, 'PROCESS', 'status', source_process['status'])
    for address, typ, name, wanted in [(job, 'JOB', 'wd', source_text(source_job['wd'])),
                                      (process, 'PROCESS', 'command', source_text(source_process['command']))]:
        assert wanted is not None
        old = field(address, typ, name)
        if cstring(old) != wanted:
            replacement = int(gdb.parse_and_eval('(void*)malloc(%d)' % (len(wanted) + 1)))
            assert replacement;inferior.write_memory(replacement, wanted + b'\0')
            f = info(typ, name);inferior.write_memory(address + f['bitpos'] // 8, struct.pack('<Q', replacement))
            # Native parser locals may still own the previous constructor text.
    for name, value in state['parent_control_scalars'].items():putscalar(name, value)
    for name, value in state['persistent_scalars'].items():putscalar(name, value)
    hash_reference=state['process']['shell_graph']['tables']['hashed_filenames']
    putscalar('hashed_filenames', allocations[plan['object_ids'][hash_reference]] if hash_reference else 0)
    hash_flag=next(row['value'] for row in state['extension']['config_tables']['shell_flags'] if row['name']=='h')
    putscalar('hashing_enabled', int(bool(hash_flag)))
    trace_flag=next(row['value'] for row in state['extension']['config_tables']['shell_flags'] if row['name']=='x')
    putscalar('echo_command_at_execute', int(bool(trace_flag)))
    for name, value in h['scalars'].items():putscalar(name, value)
    for key in ['base', 'offset']:putscalar('history_' + key, h[key])
    putscalar('last_asynchronous_pid', source_jobs['scalars']['last_asynchronous_pid'])
    # The current wait holds the live JOB/PROCESS graph, not a dead-child cache
    # record. Rebind the separately allocated historical PID cache only now.
    bg_index = plan['object_ids']['synthetic:bgpids']
    bg_address, bg_size = symbol('bgpids');assert len(records[bg_index]) == bg_size
    inferior.write_memory(bg_address, records[bg_index])
    table_address, table_size = symbol('pidstat_table')
    table = decoded(state['integer_arrays']['pidstat_table']);assert len(table) == table_size
    inferior.write_memory(table_address, table)
    # The current native child identity stays native; source PID strings elsewhere
    # are historical data and are never heuristically rewritten.
    for name, reference in state['process']['shell_builtin_functions'].items():
        value = 0
        if reference:
            description = objects[reference];module = description['module']
            values = {bases[module] + rva for symbol_name in description['symbols']
                      for rva in functions[module].get(symbol_name, [])}
            assert len(values) == 1;value = values.pop()
        putscalar(name, value)
    line = source_text(state['process']['readline']['line_buffer'])
    assert line is not None
    desired_capacity = state['process']['readline']['scalars']['rl_line_buffer_len']
    if scalar('rl_line_buffer_len') < max(len(line) + 1, desired_capacity):
        gdb.execute('call ((void(*)(int))%d)(%d)' % (function('rl_extend_line_buffer'), max(len(line), desired_capacity - 1)), to_string=True)
    lineptr = scalar('rl_line_buffer');inferior.write_memory(lineptr, line + b'\0')
    imported_undo = {allocations[plan['object_ids'][ref]] for ref, obj in objects.items()
                     if obj['kind'] == 'undo' and ref in plan['object_ids']}
    if scalar('rl_undo_list') and scalar('rl_undo_list') not in imported_undo:
        gdb.execute('call ((void(*)(void))%d)()' % function('rl_free_undo_list'), to_string=True)
    undo_ref = state['process']['readline']['undo']
    putscalar('rl_undo_list', allocations[plan['object_ids'][undo_ref]] if undo_ref else 0)
    saved_ref = state['process']['readline']['saved_history_line']
    putscalar('_rl_saved_line_for_history', allocations[plan['object_ids'][saved_ref]] if saved_ref else 0)
    gdb.execute('call ((void(*)(void))%d)()' % function('_rl_set_the_line'), to_string=True)
    for name, value in state['process']['readline']['scalars'].items():
        if name not in ['rl_readline_state', 'rl_line_buffer_len']:putscalar(name, value)
    for name in ['rl_executing_keyseq', 'rl_executing_macro']:
        reference = state['process']['readline']['strings'][name]
        putscalar(name, allocations[plan['object_ids'][reference]] if reference else 0)
    reference = state['process']['readline']['functions']['rl_last_func']
    if reference:
        description = objects[reference];module = description['module']
        candidates = {bases[module] + rva for name in description['symbols'] for rva in functions[module].get(name, [])}
        assert len(candidates) == 1;putscalar('rl_last_func', candidates.pop())
    else:putscalar('rl_last_func', 0)
    prompt = state['process']['readline']['strings']['rl_prompt']
    prompt_address = allocations[plan['object_ids'][prompt]] if prompt else 0
    invoke('rl_set_prompt', 'int(*)(const char*)', '(char*)%d' % prompt_address)
    # Undo/history aliases and all source key bindings become active only after
    # the separately constructed native child is already running.
    for reference, obj in objects.items():
        if obj['kind'] == 'keymap':
            index = plan['object_ids'][reference];inferior.write_memory(allocations[index], records[index])
    for name, ref in state['extension']['keymap_roots'].items():
        putscalar(name, allocations[plan['object_ids'][ref]] if ref is not None else 0)

    # Bash may free or overwrite the printed-command scratch during parsing.
    # Its imported storage was deliberately kept unreachable during construction.
    command_ref = state['extension']['string_roots']['the_printed_command_except_trap']
    command = allocations[plan['object_ids'][command_ref]] if command_ref is not None else 0
    assert cstring(command) == source_text(command_ref)
    putscalar('the_printed_command_except_trap', command)
    for trap in state['traps']:
        number, kind = trap['signal'], trap['disposition']
        if kind == 'default':
            gdb.execute('call ((void(*)(int))%d)(%d)' % (function('restore_default_signal'), number), to_string=True)
        elif kind == 'ignore':
            gdb.execute('call ((void(*)(int))%d)(%d)' % (function('ignore_signal'), number), to_string=True)
        else:
            command_text = decoded(trap['command'])
            buffer = int(gdb.parse_and_eval('(void*)malloc(%d)' % (len(command_text) + 1)))
            assert buffer;inferior.write_memory(buffer, command_text + b'\0')
            try:
                gdb.execute('call ((void(*)(int,const char*))%d)(%d,(char*)%d)' %
                            (function('set_signal'), number, buffer), to_string=True)
            finally:gdb.execute('call (void)free((void*)%d)' % buffer, to_string=True)
    assert history_content() == expected_history
    assert cstring(scalar('rl_line_buffer')) == line and scalar('the_line') == scalar('rl_line_buffer')
    assert (scalar('jobs'), job, field(job, 'JOB', 'pipe'), scalar('currently_executing_command'),
            field(js, 'struct jobstats', 'j_jobslots'), field(process, 'PROCESS', 'flags'), field(job, 'JOB', 'flags')) == native_identity
    assert statproc(child)['ppid'] == pid and statproc(child)['state'] not in ['T', 't', 'Z', 'X']
    report = {'status': 'BASH_NATIVE_FOREGROUND_CHILD_FINALIZED', 'logical_id': state['logical_id'],
              'child_pid': child, 'native_job_links_and_wait_preserved': True, 'user_history_unchanged': True,
              'accepted_line_bytes': len(line), 'accepted_line_replayed': False,
              'accepted_undo_restored': undo_ref is not None,
              'inactive_traps_restored': True,
              'source_commands_executed': False, 'helper_mappings_present': False}
    (scratch / 'finalize-report.json').write_text(json.dumps(report, indent=2) + '\n')
    gdb.execute('detach', to_string=True)
    print(json.dumps(report))
except BaseException as error:
    (scratch / 'finalize-error.json').write_text(json.dumps({'status': 'DIRTY_FRESH_TARGET_DISCARD',
                                                           'phase': phase, 'error_type': type(error).__name__,
                                                           'error': str(error), 'rollback_claimed': False}) + '\n')
    raise
