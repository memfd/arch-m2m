# Qualifying application adapters

[Русский](ADAPTER_DEVELOPMENT-ru.md)

An adapter maps a particular application ABI and a supported input boundary to the semantic archive schema. Register a source reader and a target constructor against exact executable and library bytes. A new package build can change structure layout, callback identities or ownership rules even when its version string is unchanged.

1. Inspect the exact ELF builds, build IDs, debug information, compiler options and upstream changes. Classify every relevant root as saved application data, fresh native runtime data or an explicitly unsupported state.
2. Compare field offsets, signedness, enums and lengths, including pointer aliases and nullable fields. Verify where the application can resume. In nano two inputs can block on the same file descriptor while requiring different continuations.
3. Update the reader and validator together. Use logical object IDs, symbolic callback identities and length-checked bytes. If a version introduces state the current schema cannot describe, extend the schema or reject that state.
4. Build objects through the target version's constructors. Reconnect aliases and ownership after allocation. Keep allocator state, executable addresses, machine stacks and dispatch caches local to the target.
5. Re-export the fresh target independently. Compare the complete logical state, resource graph and streamed data. Exercise the first input, editing, undo, history, resize, files and child exit where applicable. Include negative tests for incomplete or unsupported operations.
6. Save and independently restore the reconstructed tree with CRIU. Test each supported source/target ABI and CPU direction before advertising it. A shared intermediate representation reduces conversion work across versions; the supported pairs still need behavioral checks.

```text
source ABI A  --reader A--+
                          +--> validated semantic records --> constructor B --> target ABI B
source ABI B  --reader B--+                                                        |
                               compare logical state <-------- independent readback+
```

Planning estimates below assume one engineer familiar with the adapter, exact source and debug information, and working integration tests.

| Change | Approximate effort |
|---|---|
| Rebuild with the same layout and behavior | 1–3 engineer-days |
| Changes to tmux or nano state structures or lifecycle | 1–3 weeks |
| Substantial Bash or Readline changes | 2–6 weeks or more |
| First bounded Vim adapter for one build, normal mode and ordinary buffers | 4–8 weeks |

Active jobs, terminal buffers, arbitrary plugins and embedded runtimes require separately defined state contracts. [Editor versioning](NANO-VERSIONING.md) · [Testing](TESTING.md)
