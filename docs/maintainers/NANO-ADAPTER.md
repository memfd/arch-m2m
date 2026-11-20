# nano adapter

[Русский](NANO-ADAPTER-ru.md)

The nano 9.3 adapter in `src/semantic/adapters/nano/` supports one named buffer backed by an existing regular file. The frozen source must be waiting for the next ordinary editor input. The exported graph includes text and marks, cursor and viewport, modified state, undo/indentation groups, cut data, recorded macros, in-memory search/replace/execute histories and supported options. Local object references preserve shared links. Byte records carry a length and SHA-256.

## Proving the input boundary

A process blocked on a read from standard input may be waiting for the second part of a command. For example, Verbatim Input (Alt+V) uses a different continuation from the main editor. `boundary.certify` checks the registered eight-frame chain, call-site bytes and restartable read. The controller verifies the process identity, takes registers with `PTRACE_SEIZE` and `PTRACE_INTERRUPT`, requests the cgroup freeze and detaches with signal zero before examining frozen memory. The ownership and boundary checks apply to that capture only. Registers and stack addresses stay in the reader.

## Calling the adapter

The source guard provides `pid`, `exe_sha256`, `assert_owned()`, `assert_quiescent()` and `assert_boundary("nano-main-input")`. The last method must validate the certificate for the current capture. The file context includes the logical filename and path, exact bytes, size, mode, UID/GID and mtime, together with the observed stat identity for the local file. Configuration records contain the mode, ordered file bytes and original quote pattern. The target context must describe the newly materialized file, verified startup configuration, locale and `speed_encoding="numeric_baud"`.

```python
from semantic.adapters import nano

state = nano.export_live(source_guard, source_context)
# On the target, after materializing the file and starting the editor:
nano.validate(state)
report = nano.import_live(state, target_guard, private_dir, target_context,
                          target_guard.begin_import)
```

Here `private_dir` already exists and is private to the controller. The target guard must validate both ownership and freshness. The caller supplies the durable one-use callback and may supply `drain=` to consume owned PTY output during redraw. Only a separate export and comparison certifies the result. Test both a changed backing file and an unmatched quote pattern before allowing target allocation.

## Capturing and importing

1. `export_live` and `export_state` check the file against the editor's stat cache and validate startup provenance, locale and the quote pattern. The general Linux provider currently supports the verified `nano -I --quotestr=x FILE` form and its admitted literal variants. The component interface also supports explicitly captured configuration with exact file order and bytes.
2. `validate` and `build_plan` check the logical graph against the fresh target. Use the materialized file's device and inode to rebuild its stat cache. The original layout and interpreter-specific structures describe the source build. Target addresses and the allocation plan stay outside the portable bundle.
3. `import_live` consumes a one-use target permit. GDB on the fresh target performs native allocations, reconnects objects, checks the resulting bytes and redraws the editor. The importer restores the input-boundary value of `as_an_at` after redraw. Independently export the target after import before activation.

Additional buffers, active prompts/search/browser/completion, partially entered commands, external tools, ongoing macro recording and a lock file prevent capture. Persistent history or position logging needs a resource adapter for the corresponding files. Requalification covers UTF-8 edits, undo/redo, cut/paste, macro playback, resize, save and exit. Compare the resulting terminal state with a reference editor under the same termios ABI. [Editor versioning](NANO-VERSIONING.md)
