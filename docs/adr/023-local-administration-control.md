# 023 — Local request/reply control for administration

- Status: Accepted for phase 4 implementation
- Extends [ADR 005](005-administration-boundaries.md) and [ADR 004](004-process-model.md).

## Decision

Use an AF_UNIX stream socket in a directory controlled by the daemon. The packaged service uses `/run/barbican/control.sock`. A standalone process can opt in with `BARBICAN_CONTROL_SOCKET` pointing into its own runtime directory. A custom socket is owner-only. The packaged socket also permits the barbican service group. Verify peer credentials on the accepted connection. Clients must verify the server owner before sending administrative data.

Each connection carries one request and one reply. Prefix UTF-8 JSON with a four-byte big-endian length. Version 1 limits each body to 8192 bytes and uses a request ID. The reply identifies the serving instance, PID and configuration generation. A successful reload response is sent only after the new generation is live. A failed reload reports the retained generation. Bound client count, frame I/O and waits independently of HTTP traffic.

Keep one private socket name per running process. Publish the primary name atomically in the protected directory, so an overlapping binary upgrade can restore the old control endpoint if the successor exits. Existing signal commands retain their nginx behavior. The protocol is a local administrative interface; it never binds to an IP address.

## Consequences

The journal can wait for a particular daemon generation and probe the affected service before committing. Privilege checks precede frame processing. Incomplete requests and disconnected clients release their slots. Later challenge operations can attach their lifetime to an authenticated connection or to an explicit expiring lease. Version and bounds are checked before dispatch.
