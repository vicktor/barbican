# 014 — Keep the origin connection with its response body

- Status: Accepted
- Date: 2026-12-01

## Context

Collecting an entire origin response before replying delayed the first byte
and limited downloads to the request buffer size. Retry decisions, internal
error routes and idle connection reuse depend on different stages of the
same exchange.

## Decision

Select retries at the origin response head. Give the body reader exclusive
ownership of the Hyper connection, timers and selected peer lease. Pull
origin data when the downstream writer requests it. With buffering enabled,
collect a page or the final batch before forwarding. With buffering disabled,
forward the next available frame. Retain the fully collected, size-limited
API for library callers that require it.

Keep the lease through the last origin frame. A completed exchange can return
its socket to the group's idle cache. Dropping an active reader drops its
socket and releases its lease. The frontend timeout pauses while polling an
outstanding origin read. The existing admission limit covers the complete
downstream response.

## Consequences and verification

The HTTP server can deliver multi-megabyte bodies using bounded working
memory. A slow client eventually slows its origin. File-backed buffering and
configurable read-ahead need separate resource bounds. The buffering fixture
observes client delivery while the origin holds its suffix and verifies the
complete body for three types of HTTP framing. The timeout fixture checks
interrupted bodies and a delayed suffix. [Comparison](../validation.md#origin-response-buffering-reference)
