# Testing changes

[Русский](TESTING-ru.md)

## Source and package checks

Run the following from the repository root. Install a C compiler, libc and zlib headers for native helper tests, and mandoc for the man pages.

The workflow parser for source checks, packaging and tests is PyYAML (Arch package `python-yaml`). The utility itself uses the Python standard library.

```sh
python3 scripts/check_repository.py
make check
python3 -I -B src/runtime/native_client.py selftest
make check-install
make dist
make aur-local
mandoc -T lint -W warning man/*.5 man/*.7 man/*.8
```

The standalone PTY test opens `/dev/pts/ptmx` directly. If that node is inaccessible to your user, see the PTY step in `.github/workflows/ci.yml`. It creates a separate devpts mount with `ptmxmode=0666` in a private mount namespace, then runs the test as the original user with the selected Python interpreter.

The Python suite uses temporary files and synthetic process graphs. `make check-semantic` selects the semantic tests. The PTY selftest exercises real byte forwarding, terminal geometry and peer checks on a private terminal. The repository check looks for invalid source syntax, mismatched runtime pins and common private payloads. Review the changes as well before distributing a release.

`.github/workflows/ci.yml` runs on pushes, pull requests and manual dispatch. It exercises Python 3.11 and 3.14, the source checks, PTY selftest, packaging and man-page lint. A separate Arch container job runs the suite with root privileges, compares generated `.SRCINFO`, runs `makepkg` as an unprivileged user and checks package contents. Native restoration needs a kernel and process environment beyond this container job.

## Manual native roundtrip

`.github/workflows/synthetic-criu.yml` runs from the default branch with the `confirm_disposable_vm` input. Provision a disposable Arch x86-64 VM with matching executables, patched CRIU and root access for the job. Register an ephemeral self-hosted runner with label `arch-m2m-ephemeral` and configure access to the `criu-integration` environment. The native state directory `/srv/arch-m2m/native` must be absent.

Create the root-owned marker `/etc/arch-m2m-ci-disposable.json`:

```json
{"schema":1,"purpose":"arch-m2m-synthetic-ci","disposable":true}
```

Provision a validated **synthetic** native seed and all its capability parents under `/var/lib/arch-m2m-ci/fixture/checkpoints/`, with the approved `criu-runtime/` beside it. The harness reads `fixture.json` from the fixture directory. Substitute the actual checkpoint names and initial process count in this example. The marker and descriptor must be regular files with canonical paths. All ancestors and both files must be root-owned and protected from group and other writes.

```json
{
  "schema": 1,
  "synthetic_only": true,
  "profile": "arch-x86_64-20261116",
  "validation_record": "INDEPENDENT_SYNTHETIC_SEED_VALIDATED",
  "seed": "example-seed",
  "checkpoints": ["example-parent", "example-seed"],
  "expected_applications": 4
}
```

The synthetic seed, its validation evidence and the CRIU binaries are external prerequisites. Preflight checks their metadata before installation. The harness then restores the seed, creates a pane with known history, a variable and pending input, saves and verifies a checkpoint, and restores a second instance. It compares pane captures, continues typing and checks the resulting history and variable. Discard the ephemeral runner and VM after the job. Keep images, terminal output and command history private.

## Manual semantic CLI roundtrip

Run `.github/workflows/semantic-roundtrip.yml` from the default branch using a fresh ephemeral Arch runner, the same protected environment, runner labels and disposable VM marker described above. Keep `/srv/arch-m2m` absent. Install the registered application builds, GDB, GCC, Python, PyYAML and the native build dependencies. Under the root-owned directory `/var/lib/arch-m2m-ci/semantic/`, provision the approved `criu-runtime/`, the exact `tmux.debug`, and a root-owned `fixture.json` containing `{"schema":1,"purpose":"arch-m2m-semantic-ci"}`. No native seed checkpoint is needed for this job.

The job validates these files before installation, creates its own tmux, two Bash panes and one nano process, and runs `capture → verify → restore → capture` using the installed CLI. It compares both bundles, executes the saved pending line against the restored 1024-element array and saves the editor's pending change. A mismatch exits nonzero. Private reports stay on the disposable VM. The lower-level tree probe also writes its diagnostics before returning a failing exit status on any component mismatch.

## Semantic integration and failure cases

Use `tests/integration/semantic_tree_probe.py` in its supported isolated environment with the exact application profiles, tmux DWARF, GDB, cgroup v2 and private PID, mount and time namespaces. It uses tmux, two Bash processes and a foreground nano. Compare the entire grid stream, both Bash states, nano state and the resource graph after reconstruction. Verify an independent native CRIU restore of the new tree. On a disposable copy, submit the pending input, save and exit nano, check the returning foreground shell, then run a program in a new window.

For changes to admission or cleanup, exercise an attached client, an unsupported child, a changed file, pending terminal I/O, an obsolete boot ID, a missing capability parent and an interrupted freeze. Check that a rejected capture releases its lock and thaws only a group it froze. For application changes, include an unknown layout and an unsupported input continuation. Record the expected refusal, exact builds, behavioral assertions and CPU directions actually exercised. [Release evidence](VALIDATION.md)
