"""Fresh native topology construction. Source commands/configuration never run."""
import os
import subprocess
from .state import unblob
from .validation import validate
from .memory import require


def text(value):
    return os.fsdecode(unblob(value))


def layout_string(state, ref, panes):
    node = state['objects'][ref]
    geometry = node['geometry']
    result = '%dx%d,%d,%d' % tuple(geometry[field] for field in ['sx', 'sy', 'xoff', 'yoff'])
    if node['type'] == 2:
        return result + ',' + str(panes[node['pane']])
    opening, closing = ('{', '}') if node['type'] == 0 else ('[', ']')
    return result + opening + ','.join(layout_string(state, child, panes) for child in node['children']) + closing


def construct_owned(context, state, *, before_spawn=None, after_spawn=None):
    validate(state)
    require(getattr(context, 'fresh_target', False), 'Target must be a newly owned native process')
    context.assert_owned()
    objects = state['objects']
    mapping = {'sessions': {}, 'windows': {}, 'panes': {}, 'spawned': []}

    def command(arguments):
        context.assert_owned()
        if callable(getattr(context, 'run_tmux', None)):
            output = context.run_tmux(arguments)
        else:
            output = subprocess.check_output(['/usr/bin/tmux', '-N', '-S', str(context.socket), *arguments],
                                             stderr=subprocess.PIPE, timeout=30)
        return os.fsdecode(output).strip() if isinstance(output, bytes) else output.strip()

    # A full graph must not already exist. list-sessions may fail when empty.
    try:
        existing = command(['list-sessions', '-F', '#{session_id}'])
    except subprocess.CalledProcessError as error:
        require(b'no sessions' in (error.stderr or b''), 'Target server is not an empty native constructor')
        existing = ''
    require(not existing, 'Target already has sessions')
    command(['set-option', '-gw', 'automatic-rename', 'off'])
    command(['set-option', '-g', 'exit-empty', 'off'])
    ordinal = 0
    for session_ref in state['sessions']:
        session = objects[session_ref]
        for window_index, link in enumerate(session['links']):
            window_ref = link['window']
            window = objects[window_ref]
            # Use a horizontal strip during construction. Each spawn leaves
            # one column in the previous pane plus a separator; the newest
            # pane retains all the remaining room. This also preserves tmux's
            # native pane-list order for the final custom layout.
            build_width = max(window['sx'], 2 * len(window['panes']) - 1)
            for pane_index, pane_ref in enumerate(window['panes']):
                pane = objects[pane_ref]
                step = {'ordinal': ordinal, 'session': session_ref, 'window': window_ref, 'pane': pane_ref,
                        'process': pane['process'], 'pty': pane['pty'], 'geometry': {k: pane[k] for k in ['sx', 'sy', 'xoff', 'yoff']}}
                common = ['-c', str(context.workdir), '-e', 'HISTFILE=/dev/null', '-e', 'BASH_ENV=', '-e', 'ENV=',
                          '-P', '-F', '#{pid}|#{session_id}|#{window_id}|#{pane_id}|#{pane_pid}|#{pane_tty}']
                shell = ['/usr/bin/bash', '--noprofile', '--norc', '--login', '-i']
                if callable(getattr(context, 'spawn_argv', None)):
                    shell = list(context.spawn_argv(step))
                require(shell in [
                    ['/usr/bin/bash', '--noprofile', '--norc', '--login', '-i'],
                    ['/usr/bin/bash', '--noprofile', '--norc', '-i'],
                ], 'Only trusted no-startup-file interactive Bash constructors are supported')
                if pane_index:
                    previous = mapping['panes'][window['panes'][pane_index - 1]]
                    args = ['split-window', '-d', '-h', '-l', str(build_width - 2 * pane_index),
                            '-t', '%' + str(previous), *common, *shell]
                elif window_index:
                    args = ['new-window', '-d', '-t', '$%d:%d' % (mapping['sessions'][session_ref], link['index']),
                            '-n', text(window['name']), *common, *shell]
                else:
                    args = ['new-session', '-d', '-s', text(session['name']), '-n', text(window['name']),
                            '-x', str(build_width), '-y', str(window['sy'] + 1), *common, *shell]
                if before_spawn:
                    before_spawn(step)
                fields = command(args).split('|')
                require(len(fields) == 6, 'Unexpected native constructor response')
                server, sid, wid, pid, child = [int(value.lstrip('$@%')) for value in fields[:5]]
                require(server == context.pid, 'Constructor connected to another server')
                mapping['sessions'][session_ref] = sid
                mapping['windows'][window_ref] = wid
                mapping['panes'][pane_ref] = pid
                actual = {**step, 'pane_pid': child, 'pane_tty': fields[5], 'pane_id': pid,
                          'session_id': sid, 'window_id': wid}
                mapping['spawned'].append(actual)
                if after_spawn:
                    after_spawn(step, actual)
                ordinal += 1
                if pane_index == 0:
                    command(['resize-window', '-t', '@' + str(wid), '-x', str(build_width), '-y', str(window['sy'])])
                    if window_index == 0 and link['index'] != 0:
                        command(['move-window', '-s', '@' + str(wid), '-t', '$%d:%d' % (sid, link['index'])])
            body = layout_string(state, window['layout'], mapping['panes'])
            checksum = 0
            for char in body.encode('ascii'):
                checksum = (((checksum >> 1) | ((checksum & 1) << 15)) + char) & 65535
            layout = '%04x,' % checksum + body
            command(['select-layout', '-t', '@' + str(wid), layout])
            if build_width != window['sx']:
                # layout_parse first installs a topology that can fit the saved
                # dimensions. Restore the manual window size as well and reapply
                # its exact cell dimensions after tmux's resize adjustments.
                command(['resize-window', '-t', '@' + str(wid), '-x', str(window['sx']), '-y', str(window['sy'])])
                command(['select-layout', '-t', '@' + str(wid), layout])
            command(['select-pane', '-t', '%' + str(mapping['panes'][window['active']])])
        selected = next(link for link in session['links'] if link['index'] == session['current'])
        command(['select-window', '-t', '@' + str(mapping['windows'][selected['window']])])
    context.assert_owned()
    return mapping
