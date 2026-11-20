# Semantic and native restore

[Русский](Restore-ru.md) · [Wiki home](Home.md)

| | Semantic snapshot | Native checkpoint |
| --- | --- | --- |
| Object saved | Typed application records, logical kernel relationships and declared file data | CRIU images of a compatible running tree, captured file projections and verification metadata |
| Commands | `arch-m2m capture`, `arch-m2m restore` | `arch-m2m native save`, `arch-m2m native restore` |
| Initial source | A managed instance with known ownership and startup, such as one created with `arch-m2m new` | A managed instance restored from a verified native checkpoint |
| What must match | Supported application builds and states, target software and kernel facilities | Native CPU capability checks, required executable and library bytes, kernel facilities, toolkit, CRIU build and checkpoint dependencies |

## Rebuilding application objects

The semantic bundle declares `format: arch-m2m-semantic` and `version: 1` in its manifest. The reader checks the listed sections, sizes, hashes, supported profiles and links between records. Byte strings have explicit lengths. Compressed grid records can be read in sequence, so tmux scrollback does not have to fit in a single JSON object.

![Source applications are captured in a typed bundle. The target reconstructs processes, compares their state, performs an independent native dump and restore, and then activates the candidate.](assets/portable-restore.png)

The target runs its own verified executables, which initialize their stacks, allocator, TLS and CPU-specific dispatch. The adapters rebuild objects using those processes' representations. Bash history entries remain data. Importing an entry never requires executing the command it contains.

Order matters for a pane running nano. The constructor creates tmux and its panes, restores the supported shell state, starts the verified foreground child and fills its editor buffer, then completes the parent's wait state. It restores the saved tmux grids after startup output has settled. Next the controller independently reads back the application's state and kernel relationships. An unsaved line in nano must survive both this readback and the independent CRIU restore of the target. The controller stops the verification copy and publishes the verified candidate. Code for this sequence is in `src/semantic/backend.py` and `src/semantic/linux.py`.

## Restoring a native checkpoint

```text
arch-m2m native save                       arch-m2m native restore
    managed application tree                   verify checkpoint + dependencies
             |                                            |
         CRIU dump                                create private resources
             |                                            |
   images + file data + metadata  ----------------->  CRIU restore
                                                          |
                                               check resources and readiness
                                                          |
                                                    live instance
```

CRIU saves memory mappings, register state and information about shared kernel objects such as open files. During restore it rebuilds tasks and reconnects those objects. Native addresses and saved execution state require compatible CPU and software. Restoring the semantic bundle on another supported x86-64 machine gives it fresh execution state there. A subsequent native dump reflects the CPU and software of that target. [CRIU checkpoint and restore](https://criu.org/Checkpoint/Restore)

For native restore, arch-m2m verifies the declared images, required parent evidence and file dependencies, prepares private file projections and invokes the pinned CRIU build. A pre-resume hook places restored applications in their freezer. Before publishing a running instance the controller checks kernel relationships and supported application readiness. For nano, a private copy of its backing file may have a new device and inode number. The native path checks the file and edit graph before rebinding the editor's cached file identity.

A valid `verify` result says that the checkpoint passes the checks the command performs. The test of continuation is to restore into a fresh instance, complete previously pending input or edit a buffer there, and observe the result.
