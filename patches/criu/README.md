# CRIU patches used by the native profile

[Русский](README-ru.md)

The native profile uses upstream CRIU commit `116e56ba46382c05066d33a8bbadcc495dbdb644`. In a checkout of that commit, apply the patches in the following order. Set `patch_dir` to the absolute path of this directory first.

```sh
git checkout 116e56ba46382c05066d33a8bbadcc495dbdb644
git apply "$patch_dir/fds64.patch"
git apply "$patch_dir/early-ctty.patch"
```

1. `fds64.patch` increases the temporary descriptor array used while opening a specific PTY index from 32 to 64.
2. `early-ctty.patch` adds the opt-in `--early-ctty` restore option. It lets a session leader acquire its controlling PTY before creating children in that session. The native operator checks the saved terminal relationships before selecting this ordering. The patch preserves the CRIU image format.

Use the build instructions for the corresponding [upstream CRIU source](https://github.com/checkpoint-restore/criu). The patches retain GPL-2.0-only. Compiler, build options and dependencies affect the resulting binaries. The profile verifies the exact executable, ELF interpreter, libraries and internal links. A different build requires separate qualification with a real checkpoint and restore.
