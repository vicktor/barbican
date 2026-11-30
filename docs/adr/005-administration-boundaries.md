# 005 — Administration and daemon control boundaries

- Status: Accepted (persistent formats and wire protocol not selected)
- Date: 2026-11-30
- Context: revised product brief; extends, does not supersede, ADRs 001–004

## Context

The revised v1.0 scope includes ACME and commands for sites, certificates,
security profiles, auditing and recovery. Editing configuration now has to
preserve unmanaged bytes and coordinate with a running daemon. AST-only
reformatting would destroy comments, managed markers and user formatting.

## Options

Put all behavior in the CLI; share server internals directly with it; or define
separate administration, control and ACME libraries used by thin entry points.

## Decision

Reserve barbican-admin for planning edits, templates, profiles, audit rules and
transaction coordination; barbican-control for authenticated local request/reply
control; and barbican-acme for the shared ACME v2 lifecycle. Implement them in
phases 4–6. The parser retains original source bytes and byte spans in phase 1;
future edits must be range-based, not whole-file pretty-printing.

Generated site files use standard nginx directives. Barbican-specific automation
policy must stay outside portable site output. CLI flags and managed comments
are interfaces, not permission to freeze history or account formats now.

## Consequences

Every mutation must plan a diff, lock concurrent writers, retain a recoverable
snapshot, apply atomic file operations, validate, reload with a result and probe
the affected host. Failure restores the previous state and reloads it. Multiple
file renames are not one filesystem transaction: a journal/recovery design is
required in phase 4. Preserve symlinks, permissions and unmanaged bytes.

Rollback cannot revoke publication to certificate-transparency logs or undo CA
revocation. Certificate/DNS/hook side effects require explicit compensation and
failure reporting. --dry-run must never create orders, write DNS or run hooks.
No placeholder command may report successful issuance, reload or auditing.

## Validation and revisit criteria

Before phase 4, obtain owner approval for persistent history/account formats and
review protocol versioning, peer credentials, framing limits and locking. Test
crashes at each transaction step, concurrent writers, failed reload/probes and
byte-exact undo. Use Pebble offline and Let's Encrypt staging online. Production
CA actions, credentials, live DNS changes and external audits are not part of
the current phase 0–1 implementation.

## Sources

- Revised owner-supplied product brief, sections 6.5, 6.10 and phases 4–6.
- Existing ADR 004: immutable configuration generations and reload lifecycle.
