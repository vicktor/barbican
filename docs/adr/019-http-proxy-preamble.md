# 019 — Read load balancer metadata at connection acceptance

- Status: Accepted
- Date: 2026-12-01

## Context

The PROXY preamble describes the TCP connection. An HTTP connection may carry
many requests, including requests to virtual servers with different trust
lists. Hyper expects the first byte it sees to belong to HTTP.

## Decision

Configure framing per listening address. On a PROXY-enabled listener, read
one preamble before HTTP parsing and retain any HTTP bytes read with it.
Bound the read to 4096 bytes and the existing header deadline. Release the
preamble buffer before serving requests. Close the connection if the
required framing is missing or invalid.

Carry the advertised endpoints as immutable connection metadata. Make them
available to request variables, including after a keep-alive Host change.
The request-scoped policy in ADR 018 controls whether to adopt the source
address. The existing transport peer remains available for trust decisions.
Text UNKNOWN and binary LOCAL provide no advertised endpoint.

## Verification

The [HTTP comparison](../../tests/compat/proxy_protocol.py) observes four endpoint
fields, transport peer and effective address for three requests per connection.
It also exercises preambles sent with and separately from the request head.
