# 034. Share inherited headers between managed measures

Accepted by the owner on 2026-12-01. Extends [ADR 033](033-managed-security-measures.md).

nginx 1.28 inherits `add_header` declarations as a group. Adding a single
server-level HSTS field can suppress every HTTP-level header, including
repeated fields and fields that apply only to successful responses.

When a managed measure adds a field to a server that inherits declarations,
copy the inherited declarations into one block marked
`# barbican:begin secure header-inheritance v1` and
`# barbican:end secure header-inheritance`. Preserve the declaration bytes,
order, repetitions and `always` flags. Browser and transport fields have
their own `headers` and `hsts` blocks. A location with local declarations
already replaces its parent's set and receives the missing managed policy
alongside its own fields.

Selective undo removes the chosen measure and drops the shared block only
when the same scope has no surviving managed field. The other measure keeps
its bytes. Reapplying rebuilds inherited copies from the current configuration.
The next apply also migrates older browser blocks that contained those copies.
The existing v1 journal records the original and new file snapshots.

The initial HSTS policy is five minutes. Advancing requires an explicit stage,
one step at a time. Preload requires a separate opt-in after the one-year
stage. Generate a literal field only on a dedicated HTTPS application and
leave operator-owned HSTS under operator control. [Local comparison](../../tests/admin/secure_hsts.py)
