# Native checkpoint proof after semantic import

[Русский](NATIVE-CHECKPOINT-ru.md)

`src/semantic/native/checkpoint.py` exercises a reconstructed target tree before it can be published. The resulting native checkpoint records the CPU state and mapped files of that target. The portable archive contains the application and resource records used to construct it.

```text
semantic import --> fresh target --> CRIU dump --> independent restore
                       |                                   |
                       +---- publish only after <---- compare apps + resources
```

| Function | Contract |
|---|---|
| `snapshot_owned(factory, destination, resource_graph, runtime_dir=...)` | Check the sealed, supervised target and the approved CRIU closure. Freeze its application cgroup, use `--leave-running`, and hash mappings, private files and images. The destination must be outside the source instance so the restore mount namespace can shadow that instance safely. |
| `restore_owned(checkpoint, runtime_dir=..., readback_assets=...)` | Construct an independent PID/mount/devpts environment. Before resume, place the restored applications in their own frozen cgroup. Return a `RestoredCase` with methods to validate ownership, enter its environment, thaw or stop it. |
| `qualify_roundtrip(..., verifier=...)` | Thaw the clone and call the independent verifier. Require `SEMANTIC_AND_RESOURCES_VERIFIED` and `independent_readback: true` before issuing `NATIVE_CHECKPOINT_ROUNDTRIP_VERIFIED`. The caller retires a successful test clone. On failure, the qualification function stops the clone. |

The resource graph supplies the virtual process, session, foreground and PTY relationships. The controller verifies the session leader and controlling terminal before using the patched CRIU `--early-ctty` option. Restored applications enter their own time namespace. When nano's backing file has been recreated, rebind the stat cache after verifying its saved pointer, data bytes and file identity.

The native filesystem inventory allows up to 8,192 entries, 64 MiB per regular file and 128 MiB total. Reject hard links, unmodeled devices and IPC, ACLs, capabilities and user extended attributes. For supported unconfined processes on SELinux, record and check the exact local labels and available process security attributes. A directory may receive a different type from its parent by native policy. Check that a newly created copy receives its recorded type naturally. Carrying the source MAC policy to a different machine is outside the semantic file format.

Use `mount --no-mtab` during setup. Files created by mount tooling could otherwise change the filesystem seen by restored applications. Omit the owned listener socket from the private copy because CRIU recreates it. Validation compares the resulting filesystem along with the independently read application state. [Release evidence](VALIDATION.md)
