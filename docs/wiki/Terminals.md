# Panes, terminals and foreground jobs

[Русский](Terminals-ru.md) · [Wiki home](Home.md)

A tmux pane has two kinds of state. tmux keeps a grid of cells and a scrollback history in its own memory. Linux provides a pseudoterminal (PTY) with a master and a slave endpoint. The tmux server holds the master. The shell and its interactive child use the slave, which looks like a terminal to both programs. When an attached client sends a regular key, tmux writes input to the master. Output written to the slave is read at the master and interpreted by tmux to update the grid. [pty(7)](https://man7.org/linux/man-pages/man7/pty.7.html)

![tmux owns the PTY master and grid. nano uses the slave in foreground group J while Bash waits for it.](assets/pane-terminal.png)

Here S is the session ID of the pane's shell and J is the process group ID of its foreground editor. A **tmux session** groups windows in tmux. A **kernel session** groups processes for job control and can have a controlling terminal. The graphical layout alone cannot tell the kernel who should get the next keystroke.

## Following a foreground edit

1. In a shell with interactive job control, Bash starts nano as a child, gives its process group the foreground terminal and waits. Both tasks keep the same session ID. The foreground process group associated with the tty determines which job can normally read from it.
2. nano reads terminal input, changes its own buffer and writes screen updates. Its standard file descriptors can correctly name the PTY slave even when its *controlling terminal* is missing. arch-m2m therefore checks both the descriptors and the kernel's session, controlling tty and foreground group relationships.
3. When nano exits, Bash reaps its child and takes the terminal back for its own process group. The next prompt can then accept input. The native CRIU profile includes an early controlling-terminal step so that a restored session leader has the terminal before its child must inherit it.

A new devpts mount can allocate the same slave index inside a restored instance. The semantic constructor reserves PTY slots and checks the resulting indices. Restore also checks the window size, termios settings and foreground ownership. A pathname such as `/dev/pts/N` alone establishes none of those properties. [Kernel devpts documentation](https://docs.kernel.org/filesystems/devpts.html) · [tcsetpgrp(3)](https://man7.org/linux/man-pages/man3/tcsetpgrp.3.html) · [Linux credentials and job control](https://man7.org/linux/man-pages/man7/credentials.7.html)

A useful functional check on a disposable restored copy is to save a previously unsaved edit, leave nano, and run a command from the parent prompt. It tests the editor's memory, file backing, parent-child relationship and terminal handoff in one sequence.
