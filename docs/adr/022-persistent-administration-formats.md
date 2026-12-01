# 022 — Versioned transaction history and ACME account storage

- Status: Accepted by the owner on 2026-12-01
- Extends [ADR 005](005-administration-boundaries.md).

## Decision

Store each configuration transaction in a private directory under
`/var/lib/barbican/history/<id>/`. A JSON v1 manifest identifies the
transaction and its managed paths. Store original file contents as separate
byte-exact snapshots. Recovery must preserve absent paths, Unix filename and
link-target bytes, entry types, ownership and permissions.

Store each ACME account under `/var/lib/barbican/acme/` in a private namespace
for its CA directory and account identifier. Use versioned JSON v1 metadata
and a separate private PKCS#8 key file with mode 0600. Create state directories
with mode 0700. Keep credentials and key material out of diagnostics.

## Operational consequences

Readers must reject unknown versions before mutation. Keep staging and
production accounts distinct, including when both use the same contact.
Publish complete account records atomically. Persist transaction intent and
snapshots before changing managed paths. Coordinate writers across recovery,
validation, daemon reload and the health check. Test interruptions between
durability steps and byte-exact restoration.

The owner approved these two persistent representations. Wire framing and
concrete administrative commands are reviewed and tested as they are built.
