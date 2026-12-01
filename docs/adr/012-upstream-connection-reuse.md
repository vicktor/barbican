# 012 — Own idle HTTP connections in each named upstream

- Status: Accepted
- Date: 2026-12-01

## Context

The same named group can serve multiple locations with different outgoing
headers. Its balancer selects an address and accounts for active connections.
nginx 1.28.0 keeps an independent limit for idle sockets across those addresses.

## Decision

Keep the existing Hyper HTTP/1 transport. Give each configured keep-alive
group one idle list in its serving generation. After selection, take the most
recent matching socket. When an exchange completes, return its socket at the
front and evict from the back at capacity. Active requests own their sockets
exclusively. Request headers, retry conditions and response filters come
from the current location on every exchange.

An idle task drives the HTTP connection while waiting for checkout, EOF or
its timer. A one-shot channel transfers the connection and request sender
together. Eviction or generation teardown drops the checkout sender and wakes
the task to release the descriptor. Cancellation while checked out drops the
connection. Only an exchange with a fully collected body can return to the
list. If Hyper returns a complete unsent request from a stale cached socket,
the transport can open a fresh connection to the selected address.

## Consequences and verification

Cache capacity bounds the number of retained idle entries per group.
Connecting and active exchanges remain subject to the existing peer caps
and response semaphore. Idle tasks and checkout messages add work on a
cache hit. The proxy latency release gate requires separate measurements.

The differential observes the origin socket across client requests,
simultaneous exchanges, two addresses and distinct groups. It checks idle
retirement while clients are inactive, request count, connection age and
remote closes. [Test fixture](../../tests/compat/upstream_keepalive.py)
