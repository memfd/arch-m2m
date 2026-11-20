# Changelog

[Русский](CHANGELOG-ru.md)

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
