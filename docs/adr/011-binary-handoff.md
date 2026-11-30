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
The original process keeps its listeners and the lock on its relocated PID
file. This IPC is private to the binary handoff and creates no on-disk format.

## Validation

Independent test processes exchange two bound loopback sockets on macOS and
Linux. The child accepts a connection on each original port after the sender
has closed its copies. The tests also reject incomplete messages and invalid
readiness acknowledgements. A daemon-level upgrade additionally requires the
process recovery and download checks in the nginx reference.
