# Bash and Readline adapter

[Русский](BASH-ADAPTER-ru.md)

The adapter in `src/semantic/adapters/bash/` supports Bash 5.3.20 with Readline 8.3.6. It checks the exact ELF files in its profile. The ABI tables describe fields and symbols. Numeric addresses of the source process are private inputs to the reader.

## Calling the adapter

In the source phase, the provider holds the app-group freeze and a guard with `pid`, `exe_sha256`, `assert_owned()` and `assert_quiescent()`. Obtain the syscall number and child list from that same capture. In this primary-prompt example the graph has already established that the shell has no children.

```python
from semantic.adapters import bash

state = bash.export_live(
    source_guard.pid, source_guard, logical_id=node["id"],
    context={"source_frozen": True, "syscall": observed_syscall,
             "mode": "prompt", "children": []},
)
```

In the target phase run inside the target PID and mount namespaces. Pass the saved node's byte-record `cwd` and integer `umask`. The guard must implement `assert_fresh()`; its `begin_import` callback durably consumes permission for this particular instance. The scratch path names a new private directory under the target's control. After import, compare a separate export using `bash.compare_states`.

```python
report = bash.import_live(
    state, target_guard, scratch, begin_import=target_guard.begin_import,
    kernel_context={"cwd": node["cwd"], "umask": node["umask"]},
)
```

## Primary prompt

`export_live` requires an owned, quiescent process at the primary prompt or an admitted foreground-child wait. `export_state` follows the roots for history entries and timestamps, pending line and undo, variables and arrays, function syntax trees, aliases, completions, positional parameters, directory stack, keymaps and the kill ring. The graph represents aliases as references to shared objects and native functions as module/symbol pairs. It preserves the C string and its capacity without including unused allocation tails.

After `validate_state`, `plan_import` produces a heap plan for the fresh target. `import_live` consumes the one-use target permit before constructing objects. The constructor starts an interactive Bash with `--noprofile --norc`, matching login status, locale, terminal name and inherited hard-ignored signals. The temporary allocation helper is unloaded before independent readback. A failed partial import consumes its target.

## Parent waiting for nano

1. Verify that the saved shell is waiting for one foreground nano job from a simple literal command. Reject pipelines, lists, substitutions, alias/history expansion and commands with another statement waiting to run.
2. Supply the independently verified child argv and startup environment. The constructor uses fresh variable contexts, disables history expansion and tracing, installs a controlled Enter binding and preloads a constructor line. This keeps user keymaps, `PS0` and saved traps dormant.
3. When `import_live` reports `constructor_line_loaded`, arm the PID constructor and send one newline. Check the resulting child's identity, controlling PTY, process group and foreground group.
4. Restore nano first. Once the parent is waiting for its real child, `finalize_child` retains the target's native job, process and wait links. It reconnects the accepted line, undo, historical counters, variable contexts and inactive traps. On editor exit the kernel notifies the real parent.

The profile rejects secondary prompts, active scripts/functions, pending traps, coprocesses, loaded builtins and Readline search, completion, callback and macro submodes. A nonzero or ambiguous `TMOUT` or active Readline timeout also causes refusal. For regression coverage, compare independent exports and submit the pending line. Exercise a shell function, array, alias and completion, then check the parent after nano exits. [Integration tests](TESTING.md)
