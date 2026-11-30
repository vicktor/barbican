# 010 — Publish a set of listeners with each HTTP generation

Extend ADR 008 to servers with more than one explicit loopback endpoint. Compile
the file policies and location tree of a server once. Each address and port has
its own ordered membership, name table, default host, backlog and send buffer.
Endpoints share pinned roots, log handles, connection admission, concurrent
responses and disk permits. Pending full GETs belong to the accepting endpoint.
Expanded name-table copies have a 16 MiB budget that charges name length and
64 bytes per additional entry.

A single accept loop polls sockets in rotating order under one connection
permit. An idle port consumes no separate permit. Reload stages all new sockets
before applying changes to retained backlogs and publishing the generation.
Retired listeners close while their accepted requests drain. Root startup binds
the requested direct sockets before dropping credentials. A socket passed by the
system manager must stay in the set across reloads.

[Cross-server verification](../validation.md#multiple-http-listeners)
