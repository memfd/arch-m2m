# arch-m2m 0.5.0 release notes

[Русский](Release-0-5-0-ru.md) · [Wiki home](Home.md)

- **Consistent capture.** After the kernel confirms the freeze, the exporter checks every PID in the application cgroup again. It repeats the membership check before completing capture. A new or missing process invalidates the snapshot. [Taking a consistent snapshot](Consistent-capture.md)
- **Cancellation and startup.** Namespace workers run in a separately tracked cgroup. The controller drains it before releasing the freezer and operation lock. A FIFO used as a history file is refused promptly. Constructor startup has a rollback lease; public capture requires an instance with a committed owner and publication record.
- **Native files.** Restored private files retain their owners, timestamps and supported hardlink relationships. A hardlink crossing the captured file set requires separate handling. If Bash has a configured history filename that does not exist yet, prepare a private regular file or unset `HISTFILE` before taking a new native snapshot.
- **Bash and tmux.** Verification now compares active Readline keymaps and completion settings. When Bash waits for nano, the restored shell retains its key bindings and the saved command. nano keeps its saved row bounds after the import redraw. Large indexed arrays and long undo lists are traversed iteratively. tmux reconstructs pane topology in temporary geometry and then applies the saved layout, including tight windows such as two side-by-side panes in 3×2 cells.
- **CI.** State differences fail the integration run after its diagnostic report is written. A manual workflow exercises the semantic CLI through capture, independent native restore and recapture. The native workflow preserves synthetic fixture ownership. CI checks action pins for both YAML filename extensions and tests CLI parsing with each Python version in the matrix.

The semantic container remains version 1 with resource graph version 2. Native operators upgrading from an earlier toolkit should follow the package's native upgrade guide and retain required checkpoint parents. [Restore models](Restore.md)
