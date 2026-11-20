# tmux adapter

[Русский](TMUX-ADAPTER-ru.md)

The reader in `src/semantic/adapters/tmux/` handles the registered tmux 3.8 build. `profile38.json` fixes the executable identity and DWARF layout. Import needs matching tmux debug information. Preserve the ISC attribution on code derived from tmux.

| Interface | Responsibility |
|---|---|
| `export_owned(context, output)` | Check ownership, freeze and event-loop boundary. Read the server through `/proc/PID/mem`, replace process and PTY references with logical IDs and stream grid records through the archive writer. The caller owns the freeze and archive transaction. |
| `construct_owned(context, state, before_spawn=…, after_spawn=…)` | Populate an empty target server with sessions, windows and panes. Start controlled Bash processes at the required geometry. The constructor callbacks assign and verify the target PID/PTY relationships. |
| `import_owned(context, state, resources)` | With pane output drained, rebuild tmux's own graph and grids in the new process. The target stays runnable for its native constructors. Read the graph back independently and compare all cells via the native getter before unloading the helper. |

## Connecting the constructor and importer

Supply a source context with a PID in the caller's PID view and an `assert_owned()` method that checks the freeze and process identity. The archive writer consumes the `add_jsonl` iterator and returns its payload descriptor. A target context provides `pid`, `socket`, an existing private `workdir`, `fresh_target=True` and an ownership check. Constructor callbacks receive a planned spawn step; the second callback also receives the observed pane, process and PTY identities.

```python
from semantic.adapters import tmux

state = tmux.export_owned(source_context, archive_writer)
# Later, in the target transaction, read state from the verified bundle.
mapping = tmux.construct_owned(target_context, state,
                               before_spawn=arm_spawn, after_spawn=check_spawn)
```

Once the shell/editor imports have finished and producer output has drained, pass that mapping to `tmux.import_owned`. Supply `{"mapping": mapping, "grid_records": bundle.iter_grid_records, "debug_file": debug_file}`; the grid reader must yield the complete ordered stream. The adapter validates the debug-file hash, compares the native grid readback and checks that its temporary helper was unloaded. Release the instance for clients only after the provider has completed the remaining verification.

Saved state includes layouts, options, bindings, environments, paste buffers, prompt history and messages. The grid stream covers allocated cells in visible screens, scrollback and saved screens. It preserves colours, tab and width information, combining characters, row metadata, cursor and title state. A Unicode key may have a different internal cache index in the new process. Export its bytes and width and let the target encode its own index. Hooks and bindings are restored as dormant command trees.

Attached clients, active copy modes, grouped or linked windows, zoom, marked panes, images, hyperlinks, pending terminal I/O and jobs require additional state. The adapter rejects these cases before completing capture. Test corrupt references, malformed grid streams and unsupported modes. Exercise binary paste buffers, changed cache indices and new-window execution on a disposable restore. [Validation record](VALIDATION.md) · [tmux 3.8 sources](https://github.com/tmux/tmux/tree/3.8)
