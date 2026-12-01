# 033. Mark security measures separately inside managed sites

Accepted by the owner on 2026-12-01.

## Decision

Use independent comments named `# barbican:begin secure FEATURE v1` and
`# barbican:end secure FEATURE` within the managed site. An explicitly
selected measure may own several blocks if a location overrides its parent.
Each insertion owns its leading newline and ends at the newline after its
closing marker. Undo removes just those byte ranges. Directives and comments
outside them retain their original bytes, including later operator edits.

Apply and undo use ordinary single-stage v1 transactions and the existing
configuration, reload and site checks. Whole-transaction rollback remains
available by ID. Reject malformed or unknown header block versions. Treat
marker-like text inside a quoted configuration argument as data.

The headers measure respects an operator's explicit fields and adds missing
policy fields. Where a new server-level declaration replaces nginx inheritance,
copy the effective inherited declarations, including duplicates. Reapplying
the measure refreshes those copies. Keep a split site's redirect server and
certificate block untouched.

## Verification

A local differential checks primary and child policies, a separate virtual
host, idempotence, a later operator edit, private history and exact undo.
[Integration test](../../tests/admin/secure_headers.py)
