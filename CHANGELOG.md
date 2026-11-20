# Changelog

[Русский](CHANGELOG-ru.md)

## 0.5.0

- Contain semantic worker cancellation, check publication and frozen membership, and unwind incomplete constructor startup.
- Restore file ownership and in-scope hardlinks in native projections. Refuse a configured, absent history file in a new capture or selected restore.
- Preserve and compare Readline settings and active keymaps, traverse large arrays and undo lists iteratively, and reconstruct small tmux layouts.
- Exercise public semantic migration in a manual CI workflow. Enforce comparison exit status, fixture metadata, the Actions lock and the selected Python interpreter. [Release notes](docs/wiki/Release-0-5-0.md)

## 0.4.0

- Guard native save with an independent freezer watchdog. It retains the operation lock, drains the worker cgroup after cancellation, and thaws the original application group.
- Verify every saved non-ELF mapped-data file independently of the host copy. Check the CRIU file inventory, aliases, hashes, modes and interpreter against the package profile before use in either backend.
- Publish semantic captures from a synchronized, private directory on the destination filesystem using an atomic no-replace rename.
- Record per-process seccomp admission in resource graph version 2. Schema 1 remains readable by `inspect` and `verify`; restoration requires a fresh capture with evidence of the disabled mode.
- Make source checks, source archives and AUR recipe generation use the reviewed `SOURCE-FILES` inventory. On a Git checkout the inventory must also match the index.
- Allow the exact historical 0.3.0 native checkpoint toolkit as data after verification against its known digest. New native operations use the current initialized toolkit. See the [native upgrade procedure](docs/administrators/ARCHITECTURE.md).

## 0.3.0

- Expose `arch-m2m new/capture/inspect/verify/restore/attach` and a separate
  `arch-m2m native` command family for machine checkpoints.
- Introduce the `arch-m2m-semantic` archive identifier. Application and file payloads
  retain their original encoding. Older archives require a one-time offline conversion.
- Use `/srv/arch-m2m/{native,semantic}` and per-instance service names under the
  new prefix. Native checkpoints require the matching toolkit and capability parents.

## 0.2.0

- Add typed semantic archives, bounded streaming data validation and a closed
  registry for tmux3.8, Bash5.3.20/Readline8.3.6 and Nano9.3.
- Export supported application data without source machine stacks, TLS,
  allocator pointers or CPU dispatch state; reconstruct fresh native targets.
- Add exact PID/PTY construction, two-phase foreground Nano/Bash continuation,
  independent application/resource readback and mandatory real native CRIU proof.
- Add managed `new`, `attach`, `ls`, `export`, `verify`, `inspect` and
  `restore`; preserve the separate legacy backend and its twelve pinned files.
- Add read-only certification of the nano input boundary, source-freezer failure
  cleanup, explicit target transactions and native inherited-label handling.
- Extend tests, packaging, man-pages and adapter-development documentation.

Support remains build- and state-specific. Active external jobs, arbitrary
versions, unrestricted existing-PID adoption and MAC-policy migration are not
declared implemented. Hardware qualification is recorded separately in the
portability guide and qualification reports.

## 0.1.0

- Extract the validated managed tmux/Bash/nano CRIU backend into a source package.
- Preserve byte-level compatibility with the reference twelve-file toolkit.
- Add explicit fresh-state initialization and read-only profile diagnostics.
- Provide man-pages, local Arch packaging, AUR release generation and CI scenarios.
- Document the current seed/ABI/CPU restrictions and a future semantic Intel/AMD
  backend. No claim of hardware-independent images or arbitrary tmux adoption.

No user checkpoints, runtime libraries, credentials or private test evidence are
included in this release.
