# 013 — Time origin I/O separately from frontend response work

- Status: Accepted
- Date: 2026-12-01

## Context

A fixed budget for a complete HTTP exchange aborts valid long responses,
including those making regular progress. Body frames alone also hide socket
reads consumed by HTTP framing. nginx 1.28.0 uses different stages for
sending the request, waiting for complete headers and reading the body.

## Decision

Observe actual TCP reads, writes and flushes beneath Hyper. Keep counters on
the connection and timers on each attempt. A cached socket therefore takes
the current location's timeout. Once the request has flushed, start the
header deadline. Body read progress can renew that timer. Match nginx's
300 ms event-timer coalescing for small deadline changes.

Suspend the frontend response deadline while awaiting the origin. Restore a
frontend budget for local work and client writes when that attempt sequence
returns. Admission, request bodies, response buffers, peer leases and the
retry policy retain their respective bounds. A slow origin making progress
can occupy one of the configured response slots past 15 seconds.

A timeout before complete headers enters the origin retry policy. A timeout
after the headers keeps the origin status and ends the downstream transfer
without completing its framing. The current bounded proxy withholds an unfinished fixed-length body in this
case. For chunked responses it preserves the received prefix and omits the
terminating chunk. Streaming and nginx buffer-size policy are
separate phase 3 work.

## Validation

The differential checks intervals between raw body reads, fragmented
headers, fallback to another peer, and incomplete downstream transfers.
A 16-second delayed response crosses both earlier fixed deadlines.
[Executable comparison](../../tests/compat/proxy_io_time.py)
