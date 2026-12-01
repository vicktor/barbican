# 017 — Hand negotiated WebSocket connections to a bounded duplex relay

- Status: Accepted
- Date: 2026-12-01

## Context

The HTTP/1 parser may read origin application data together with a 101
response. Ordinary proxy bodies use memory, temporary files and an idle
connection cache. An upgraded connection needs independent traffic in both
directions and exclusive ownership of the socket.

## Decision

Use the existing Hyper parser for the handshake. Require an incoming
HTTP/1.1 WebSocket GET, configured origin upgrade fields and an accepting
origin response. Detach the selected origin TCP socket and Hyper's read-ahead.
After the HTTP server has flushed the 101 head, relay the read-ahead and
subsequent bytes using a dedicated 8 KiB buffer in each direction. The
endpoints interpret WebSocket frames. Each direction can make progress
while the other waits for data or space.

Hold the frontend admission permit and peer lease through the relay.
A switched socket leaves the HTTP cache permanently. The relay uses the
origin read and write settings and the frontend write timeout. On EOF or an
I/O failure it drops both sides. A graceful quit allows existing tunnels to
finish. Write the access log after the relay ends.

## Verification

The differential uses a live WebSocket origin. It checks read-ahead,
simultaneous peer capacity, fragmented frames, binary data, a rejected
handshake, an idle tunnel and graceful shutdown. [Test and measurements](../validation.md#websocket-upgrade-reference)
