# 011 — Transfer listening sockets over a private Unix socket pair

## Context

ADR 004 requires a replacement binary to reuse the live listening sockets,
demonstrate readiness and leave existing requests with their original process.
Barbican may hold several listeners, including an independently activated socket.

## Decision

Use an anonymous Unix datagram socket pair for the parent and its immediate
successor. Pass one endpoint to the new executable through standard input.
Send a duplicate of each listening descriptor with SCM_RIGHTS, followed by
an end marker. The receiver obtains owned descriptors through rustix, sets
close-on-exec before starting threads and confirms readiness separately.
Use POSIX spawn with a standard-input duplication file action to start the
successor from the original executable path and arguments. Monitor the
private socket asynchronously and reap the child on SIGCHLD. If readiness
takes more than five seconds, stop the provisional process and recover its PID.
The original process keeps its listeners and the lock on its relocated PID
file. This IPC is private to the binary handoff and creates no on-disk format.

## Service manager ownership

Keep NotifyAccess=main. While both generations run, the original process stays
MainPID and handles successor failure. When the operator retires the original
process, it sends MAINPID and READY to the manager, followed by a BARRIER
descriptor. It waits for the manager to close the descriptor before exiting.
The original process suppresses STOPPING during takeover. A listener obtained
from the socket unit carries its activation flag alongside its descriptor so
the successor can enforce the same listener requirement on later reloads.

## Validation

Independent test processes exchange two bound loopback sockets on macOS and
Linux. The child accepts a connection on each original port after the sender
has closed its copies. The tests also reject incomplete messages and invalid
readiness acknowledgements. A daemon-level upgrade additionally requires the
process recovery and download checks in the nginx reference.
