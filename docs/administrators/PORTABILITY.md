# Semantic portability and supported states

[Русский](PORTABILITY-ru.md)

A semantic bundle describes the work in a session at the instant of capture. It can move between Intel and AMD x86-64 systems because the target starts fresh native executables, each with its own instruction selection, allocator, stack and thread-local storage. The source and target need the registered Arch application and library builds. The release's application adapters are registered for tmux 3.8, Bash 5.3.20 with Readline 8.3.6, and nano 9.3.

```text
source processes   -->  semantic bundle  -->  new native processes
                         + tmux grids          |    tmux
                         + Bash state          |    +-- Bash (prompt)
                         + nano buffer         |    +-- Bash (wait)
                         + PTY/file graph      |        +-- nano
                                               v
                                  read back apps and resources
                                               |
                                      CRIU dump + restore
                                               |
                                    publish verified instance
```

## What crosses machines

| Section | Examples of saved state |
|---|---|
| tmux | Session/window/pane topology and layouts, normal and saved screens, scrollback cells and attributes, UTF-8 text, options, environment, supported bindings, dormant hooks and binary paste buffers |
| Bash and Readline | Per-shell command history and timestamps, partial input and its undo list, variables and arrays, functions, aliases, supported completion definitions, keymaps and kill ring |
| nano | Named buffer with unsaved edits, line graph and undo data, cursor and selection, cut buffer, recorded macro, settings and the backing file |
| Linux resources | Logical parent, process group, session and terminal relationships, virtual PIDs, PTY numbers, foreground process group, window size, termios, allowed descriptors, cwd, umask, limits, credentials, signal state and clock anchors |

`arch-m2m capture` writes an `arch-m2m-semantic` format version 1 directory. Its manifest identifies the application adapters, inventories sections and records lengths and SHA-256 digests. Cross-references use logical object IDs. Arbitrary byte strings carry a base64 representation, length and digest. Compressed JSONL records store terminal grids. Restore validates sections and their references before creating an instance. Format identifiers from earlier releases require a separately verified conversion.

The capture controller reads tmux and Bash in their frozen application cgroup. For nano it also checks the current register and stack-frame evidence that distinguishes the editor's main input loop from a pending multi-key operation. The importer builds the destination objects using destination allocations. When a pane is running nano, it creates the child in the waiting Bash process, restores the editor, completes the parent's wait state, then restores the tmux screens. Shell history, functions and hooks are transferred as data. The tool does not run commands from the captured history.

## Prepare the session for capture

| Component | Admitted state | Examples that require action before capture |
|---|---|---|
| Source tree | An instance with a valid owner record and startup information from the semantic constructor | An arbitrary process ID, a native-backend owner or an existing directory from a previous boot |
| tmux | Detached server waiting for input, with supported windows and panes | Attached clients, copy mode, grouped/linked/zoomed/floating windows, marks, hyperlinks, images, pending terminal I/O |
| Bash | Primary Readline prompt (possibly with partial input), or simple foreground wait for one supported nano child | Running script/function/trap, secondary prompt, active search/completion/macro, additional jobs, nonzero or indeterminate `TMOUT`, active Readline deadline |
| nano | Main editor input loop, one existing named regular file, explicit startup configuration | A prompt, pending key sequence, unnamed or multiple buffers, external command, history/position logging or an unverifiable configuration |
| Kernel resources | Single-threaded processes with the registered root credentials, supported internal PTYs and one listener | Active SSH/TCP connections, external pipes, unknown devices or pending terminal data |

For the editor profile, launch nano from the pane with literal arguments, explicit `-I` (or `--ignorercfiles`) and one `--quotestr=PATTERN` option before the filename. The import code needs to establish exactly which configuration the running editor used. A simple `nano -I --quotestr=x notes.txt` works with an existing suitable file in the instance's private home. A pipeline or a shell command following nano would leave the parent with additional work to execute and does not meet the supported wait profile.

## Files and system policy

Back up external project data separately. The supported working directories are `/`, `/root`, `/home` and descendants of the latter two. The declared history/editor files must be regular single-link files within the supported roots, or explicitly absent where the profile permits it. The file bounds are 16 MiB per file and 64 MiB total. Semantic restore creates private home directories and `/tmp`, and uses the host's installed programs and network. Two restored sessions can still access the same resources outside those private paths.

For admitted files, the bundle preserves contents, mode, UID/GID and modification time. User xattrs, ACLs, capabilities and custom security labels are outside this profile. An inherited `security.selinux` label is accepted when it matches the parent directory. The destination filesystem supplies its local label. Process admission requires an unconfined context and no exec/fscreate/sockcreate/keycreate overrides. The local CRIU roundtrip checks the destination's actual file labels and available process security attributes.

The independent CRIU checkpoint created during restore belongs to the destination CPU and native runtime. For another semantic transfer, capture the restored managed instance into a new semantic bundle. Application builds, supported continuations and CPU combinations require qualification. [Validation scope](../maintainers/VALIDATION.md) · [Operator procedure](SEMANTIC_SETUP.md)

## Security state in semantic bundles

Container version 1 can hold different resource graph revisions. Starting with 0.4.0, capture writes resource graph version 2 with the observed seccomp mode for each application. The supported value is zero (disabled). A filtered source or target is refused. `inspect` and `verify` can still read an older resource graph; their JSON result reports `source_seccomp_evidence: "unrecorded"`. Restore requires the new evidence. Capture again from the live managed source to obtain it. An old bundle alone cannot establish the original kernel policy.
