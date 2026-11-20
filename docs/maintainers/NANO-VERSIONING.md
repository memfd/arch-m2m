# Editor versioning and potential Vim support

[Русский](NANO-VERSIONING-ru.md)

For a new nano build, compare the text, cursor, selection, undo, saved positions and configuration roots against the exact upstream source and DWARF. Review the semantics of every field that changed. In nano 9.3 the positions register's `latest_timestamp` caches a file modification time. The quote-pattern string can be freed after regex compilation. Reading that pointer at checkpoint time would not recover the startup expression. Keep a verified startup record instead. Terminal speed representations also depend on the userspace ABI.

Requalify the main input boundary and test redraw, edit, undo/redo, cut/paste, UTF-8, resize, write-out and exit. Compare editor bytes and the terminal's foreground process group after the parent reaps the child. [nano adapter](NANO-ADAPTER.md)

### Scoping Vim

Vim support is a possible extension. A first profile would fix one build, normal mode, a known set of ordinary buffers and an idle editor. Save unsaved text and modified flags, encodings, file formats, undo branches, marks, registers, search and command history, windows, tabs, options and admitted mappings. Restore them with startup scripts and autocommands kept from running during construction.

Vim sessions describe views and settings. Registers and history may be written through viminfo. Persistent undo checks the buffer contents when loading its undo tree and omits text properties. Reopening a terminal window from a session can start its command again. To preserve such a child, its own runtime needs a supported checkpoint protocol. [Views and sessions](https://vimhelp.org/starting.txt.html#views-sessions) · [viminfo](https://vimhelp.org/starting.txt.html#viminfo) · [Persistent undo](https://vimhelp.org/undo.txt.html#undo-persistence) · [Terminal sessions](https://vimhelp.org/terminal.txt.html#terminal-session)

Jobs, channels, timers, executing Vimscript frames and objects in embedded languages each extend the scope. Define their ownership and resume conditions before adding a capability. [Development estimates](ADAPTER_DEVELOPMENT.md)
