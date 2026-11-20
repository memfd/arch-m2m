# Capture and restore a semantic bundle

[Русский](SEMANTIC_SETUP-ru.md)

Use this procedure to move an owned tmux tree to another Arch Linux x86-64 system. Issue the commands from a root shell on the host, outside tmux. The examples use new instance and bundle names on each machine. Check the [supported states](PORTABILITY.md) before starting the session you plan to migrate.

## Prepare the software

Both systems need the registered tmux 3.8, Bash 5.3.20, Readline 8.3.6 and nano 9.3 builds and their matching libraries. The tool checks the actual ELF contents. A matching package version string alone cannot establish compatibility. Use the installed profiles and `arch-m2m adapters` to identify the supported builds.

Provide Python, systemd in the initial host environment, a delegated cgroup v2 subtree with freezer support and writable `cgroup.kill` (Linux 5.14 or later), and Linux PID, mount and time namespaces. Install GCC to build the helpers locally, or supply a trusted helper directory with `--helpers-dir` on `new` or `restore`. It must be a private root-owned directory with mode 0700, the expected helpers and their manifest. On the destination, install GDB and util-linux tools including `nsenter`. Keep `dirname` from coreutils in the controller's `PATH`.

## Create and capture the source

```sh
arch-m2m new --name source-01 --session work
owner=/srv/arch-m2m/semantic/instances/source-01/constructor-owner.json
arch-m2m ls --owner "$owner"
arch-m2m attach --owner "$owner" --session work
```

The new instance starts tmux and Bash with a private home and without shell startup files. The owner record binds operations to this instance and its namespaces. Work in the session until you are ready to capture. For a supported nano session, start it over a single existing file in the private home with explicit options, for example `nano -I --quotestr=x notes.txt`.

Detach every client using the tmux detach binding and finish unsupported jobs. Leave a shell at its primary input prompt, or waiting for a supported foreground nano editor. Then run on the source host:

```sh
bundle=/root/work-bundle
arch-m2m capture --owner "$owner" --output "$bundle"
arch-m2m verify "$bundle"
arch-m2m inspect "$bundle"
```

Capture uses a private temporary directory beside the destination. Choose a new name under a protected path: its ancestors must be owned by root (or the invoking user); if writable by others, they need the sticky bit. Each data file and directory is synced, the copied bundle is verified and then published atomically without replacing any existing name. If syncing the parent fails after publication, the diagnostic identifies the complete bundle and reports that crash durability was not confirmed.

Capture requires an unused output path. The controller briefly freezes the source application group and releases it when capture finishes, including after a validation error. Copy the entire completed bundle to the destination, including its manifest and compressed grid sections. The restore example assumes the bundle was copied to `/root/work-bundle` there.

## Prepare the destination

`new` initializes the semantic state directory automatically. On a host used only for restore, run the same initializer from the installed package before placing the CRIU runtime:

```sh
/usr/bin/python3 -I - <<'PY'
import sys
sys.path.insert(0, '/usr/lib/arch-m2m')
from semantic.linux import HOST_ROOT, initialize_state

print(initialize_state(HOST_ROOT))
PY
```

The initializer prepares `/srv/arch-m2m/semantic`, its `OWNER` marker, and private `instances` and `runtime` directories. If it finds a conflicting directory or ownership marker, investigate the existing installation before proceeding.

| Destination asset | Where to place it |
|---|---|
| Approved patched CRIU executable, interpreter-compatible libraries, launcher and manifest | The extracted runtime must be rooted at `/srv/arch-m2m/semantic/runtime/criu-runtime/`, with `bin/criu`, `run-criu` and `runtime-manifest.json` inside |
| Matching tmux debug information (DWARF) | A canonical absolute file path. The example uses `/srv/arch-m2m/semantic/runtime/debug/tmux.debug` |

Supply the assets from a trusted source. The CRIU executable must include the registered PTY allocation and early controlling-terminal patches. The package ships the program profile at `/usr/lib/arch-m2m/profiles/criu-116e56b-fds64-earlyctty.json`. The runtime and tmux debug file are distributed separately. To check the provisioned CRIU runtime:

```sh
/usr/bin/python3 -I - <<'PY'
import sys
sys.path.insert(0, '/usr/lib/arch-m2m')
from semantic.native.checkpoint import verify_criu

print(verify_criu('/srv/arch-m2m/semantic/runtime/criu-runtime'))
PY
```

## Restore and attach

```sh
bundle=/root/work-bundle
runtime=/srv/arch-m2m/semantic/runtime
arch-m2m verify "$bundle"
arch-m2m restore "$bundle" --name restored-01 \
  --tmux-debug "$runtime/debug/tmux.debug" \
  --criu-runtime "$runtime/criu-runtime"
owner=/srv/arch-m2m/semantic/instances/restored-01/constructor-owner.json
arch-m2m ls --owner "$owner"
arch-m2m attach --owner "$owner" --session work
```

Restore validates the archive, checks the debug-file hash and constructs a new native tree. It independently reads back the application state, terminal grids and kernel resources, then saves and restores a separate copy with CRIU on the destination. Publication of the new instance requires all of these checks. If an import fails, consult its diagnostics and retry with a fresh name after correcting the cause.

## Stop an instance

Version 0.3 has no CLI stop command or automatic restore at boot. Detaching a client leaves tmux running. Capture the work you want to keep before terminating an instance. The following example acquires the operation lock and validates ownership before stopping the instance's own `arch-m2m-semantic-NAME.service`. An active client or operation can hold the lock.

```sh
/usr/bin/python3 -I - "$owner" <<'PY'
import fcntl
import os
import sys
from pathlib import Path

sys.path.insert(0, '/usr/lib/arch-m2m')
from semantic.linux import HOST_ROOT, open_runtime_lock
from semantic.native.factory import Factory

owner = Path(sys.argv[1]).absolute()
if owner.name != 'constructor-owner.json' or owner.parent.parent != HOST_ROOT / 'instances':
    raise SystemExit('Expected a semantic instance on this host')
factory = Factory(owner.parent)
fd = open_runtime_lock(factory.case)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    factory.assert_owned()
    factory.stop()
finally:
    os.close(fd)
PY
```

After a reboot, use the saved bundle and a new instance name. Keep matching software and separate backups of any external files needed to continue working.
