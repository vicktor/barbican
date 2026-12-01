# 016 — Spill buffered origin responses under downstream backpressure

- Status: Accepted
- Date: 2026-12-01

## Context

ADR 015 bounded in-memory read-ahead. nginx permits an origin to finish
while a downstream socket is blocked, even when the response exceeds that
memory budget. Its temporary file limit bounds cumulative writes per response.

## Decision

Pin the configured base directory in each serving generation. When memory
is full and the client socket reports a blocked write, create one exclusive
mode-0600 file relative to the directory descriptor. Use the configured
numeric subdirectories. Immediately unlink the file. Open each subdirectory
without following symlinks and reject directories writable by group or others.
Use positional reads and writes on the blocking pool.

Keep memory buffers and file extents in transfer order. Merge adjacent
extents so metadata grows with the number of memory buffers. Publish a
range only after its write completes. Once the cumulative file limit is
reached, wait for the client to free memory. Client cancellation drops the
queue and aborts the producer. An already-running filesystem operation owns
its descriptor through completion. Keep the frontend deadline active for a
blocked client write and for replay of a file extent.

## Consequences and verification

Disk capacity now matters to a buffered proxy. The administrator chooses
the filesystem and limit. A graceful quit drains accepted transfers,
including data held by unlinked descriptors. Static-only sites need no
proxy temporary directory. Disk use, cleanup and client-visible results have
a [paired nginx comparison](../validation.md#origin-temporary-file-reference).
