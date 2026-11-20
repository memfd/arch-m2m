# Release validation

[Русский](VALIDATION-ru.md)

| Release | Scope | Observed result |
|---|---|---|
| 0.2.0 | Semantic restore between Intel and AMD x86-64 in both directions | tmux 3.8, two Bash 5.3.20 processes with Readline 8.3.6 and one nano 9.3 process passed independent application and resource comparisons, including 185 tmux grid records. A native CRIU dump and restore of each reconstructed tree passed the same comparisons. |
| 0.2.0 | First input after restore | Bash accepted the saved pending line on Enter. nano wrote the imported unsaved text and exited. Its parent reaped it, regained the terminal and used a restored function and variable. A new tmux window executed an external program. |
| 0.3.0 | New container identifier and CLI | Converting the four-process semantic fixture changed the manifest format identifier and preserved all six payload files byte for byte. Restore, independent native CRIU verification and a subsequent capture using the new CLI passed. The recapture matched the four applications, resource graph and 185 grid records. |

Both hardware directions used the same registered Arch application and library builds. The 0.3.0 checks covered the renamed interface on one platform. The two-way hardware result belongs to 0.2.0. The semantic qualification record ships as `/usr/lib/arch-m2m/semantic/qualification.json`.

After the 0.2.0 hardware run, focused tests covered the activation marker being written last, a missing `dirname` in the controller's `PATH`, and rejection of active or ambiguous Bash/Readline timeouts. Code hashes in qualification records identify the revision used for each run. A release that changes a build, kernel resource policy or allowed application continuation needs qualification for that change. [Testing scopes](TESTING.md)

## Source and packaging records

| Release | Checks run for that release |
|---|---|
| 0.2.0 | The suite contained 155 tests. Under root all 155 passed. As a regular user, three root-only tests were skipped. Source checks covered 135 files, including 79 Python files, and verified all 12 runtime source pins. A temporary installation produced 99 files. Man pages passed mandoc lint. |
| 0.3.0 | All 157 tests passed under root. Temporary installation and man-page lint passed. On Arch, `makepkg` built the package and `pacman` installed it. An independent native restore also verified tmux sessions, windows and panes, Bash state and the nano editing graph. |

File and test counts describe the release at the time of those checks. Source and packaging checks can be repeated independently of the privileged restoration tests.

## Additional checks for 0.4.0

The native operator restored an independently stored 0.3.0 checkpoint with its original capability parents, then produced and independently restored a fresh 0.4.0 save. Pane screens, Bash heaps and histories, and nano editing state matched. Separate controller-termination tests interrupted the worker and an in-progress CRIU dump. In both cases the original application group thawed and answered tmux queries. An interruption after CRIU had written memory pages also left a completed, verifiable dump. Verification refused a missing saved loader cache even when the host still contained the matching file. The semantic CLI also created, captured, verified, restored and recaptured a fresh two-process tmux/Bash instance using resource graph version 2. Its application, terminal and resource readbacks matched. These checks used x86-64; the earlier bidirectional hardware matrix remains scoped to its original revision.

## 0.5.0 acceptance

A public semantic CLI roundtrip reconstructed tmux, two Bash processes and a foreground nano. The recaptured application records, terminals, resources and grids matched. The restored shell executed a pending command using element 1023 of its indexed array. nano saved the previously unsaved line and exited to Bash. A separate tmux 3.8 layout test checked the dimensions, positions and IDs of panes in 3×2 and 1×5 windows.

On disposable instances a timed-out export and a terminated capture controller drained the worker group, including a detached grandchild, before releasing the source. An addition to an already frozen group invalidated capture. Interrupted constructor startup left no active unit or PID 1 from the attempt. A native save/restore retained non-root UID/GID, modes, link targets, precise mtimes and hardlink relationships. A previously recorded, unsafe missing history path blocked a direct restore but did not invalidate an independently safe child that referenced that snapshot as a capability parent. These checks cover the exercised x86-64 configurations; the bidirectional CPU results above belong to their original release.
