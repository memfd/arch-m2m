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
