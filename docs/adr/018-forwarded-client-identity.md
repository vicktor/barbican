# 018 — Keep forwarded client identity within an HTTP request

- Status: Accepted
- Date: 2026-12-01

## Context

Several requests can arrive over one proxy connection. Trust rules and
forwarding headers may differ between requests. The upstream selector,
generated request headers and the access log all need the same client
address. Operators also need access to the original TCP peer.

## Decision

Retain the transport peer for the lifetime of the connection. In configurations
with a numeric trust list, create a fresh identity for each HTTP request and
share it with request processing and the access logger. Apply the server's
policy first. The location's policy runs in the access phase if the request
has yet to acquire a forwarded identity. Internal redirects keep that identity.

Perform numeric CIDR comparisons locally. A forwarded address can replace the
current address only while that address belongs to a configured network.
Use the effective address for origin placement, request variables and logs.
Connection-level diagnostics continue to use the socket peer.

## Consequences

Configurations that use trusted client headers bypass shared pending static
GET responses. This lets every caller evaluate its own headers and log its
own address. Configurations with an empty trust list retain shared reads and
allocate no per-request identity object. Hostname resolution, Unix peers and
forwarded port variables require separate implementation and evidence.

## Verification

The [comparison](../../tests/compat/real_ip.py) observes the effective and
original addresses at a local origin and checks combined logs across repeated
requests on one connection.
