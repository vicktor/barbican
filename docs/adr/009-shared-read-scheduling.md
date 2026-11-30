# 009 — Schedule overlapping full static reads

ADR 007 closes a shared GET group before its first filesystem lookup. A burst
can therefore start several independent reads of the same representation while
earlier groups are still doing I/O. Measurements on Debian found different
scheduling costs on the two supported Linux architectures.

On Linux x86-64 the initializer yields once before submitting a shared read.
On Linux arm64, when at least three responses have been admitted, initializers
for the same key acquire a per-key mutex before taking a filesystem permit.
Waiters can join the next group during the previous read. The blocking task
owns both guards until its file work finishes, including if its client
disconnects. A request that arrives after a group's lookup has begun needs
a fresh lookup. Range requests, conditional requests and HEAD keep their
independent reads. Idle mutexes have only weak references in the table and
are swept on insertion. Different keys retain independent disk admission.

A six-order comparison ran the previous and candidate binaries alongside
nginx on each runner. The gain was strongest on shared files. Revisit these
policies against distinct-file traffic and tail latency as routing, storage
and hardware change. [Measurements](../validation.md#same-host-comparison-with-the-previous-barbican-release)
