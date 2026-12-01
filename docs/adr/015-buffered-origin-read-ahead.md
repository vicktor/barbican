# 015 — Bound in-memory origin read-ahead by count and size

- Status: Accepted
- Date: 2026-12-01

## Context

ADR 014 introduced streamed delivery and downstream ownership of the origin
exchange. When buffering is enabled, nginx can continue reading a fast origin
while the client has a full TCP receive window. The configured number and
size of buffers affect how far it can read when temporary files are disabled.

## Decision

After the first buffered page, transfer origin I/O and its peer lease to a
producer owned by the downstream body. Reserve a slot before reading another
batch. Each slot contains at most one configured buffer. Keep unused bytes
of an origin frame for the next batch. A complete origin message can release
the peer and return its connection to the cache. Cancellation aborts the
producer, including a task blocked reading upstream or waiting for queue
space. The consumer distinguishes the explicit end of the message from a
producer that stopped unexpectedly.

Unbuffered responses retain the pull-driven path of ADR 014. Read-ahead is
memory-only. Explicit nonzero temporary-file limits require a separate disk
resource policy.

## Consequences and verification

An administrator can trade more working memory per active response for less
time holding a fast origin socket. The first page, one origin frame, HTTP
framing and kernel socket buffers also consume memory. The paused-client
comparison varies count, size and buffering independently and verifies every
byte when reading resumes. [Read-ahead comparison](../validation.md#origin-read-ahead-capacity)
