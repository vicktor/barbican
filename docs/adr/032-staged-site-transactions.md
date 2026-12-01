# 032. Recover HTTPS site creation under a single history ID

Accepted by the owner on 2026-12-01.

## Decision

Use history v2 for HTTP-01 site creation. Keep history v1 for existing records
and single-stage operations. Hold the same exclusive writer lock until the
final application or the restored generation passes its checks.

The first prepared manifest records the original and provisional images. The
provisional HTTP server answers the ACME challenge through the control socket.
It returns an empty response for regular traffic and exposes no application
files. Once the CA issues, persist the chain, private key, profile and final
configuration snapshots before replacing any provisional image. A replaced
entry records its provisional stamp, keeps its provisional snapshot in
`INDEX.after` and places final bytes in `INDEX.final`. New entries use the
existing snapshot names and owner, digest and permission checks. The update to
the manifest uses an atomic rename and directory fsync. Both stages share the
same transaction ID, private history directory and size limits.

Install the certificate files before selecting the TLS configuration. Remove
the enable link before removing its targets during restoration. A prepared
record permits the known provisional image while recovering the original
state. A committed record requires the final images before an operator can
undo it. Report the transaction ID on failure. A private ACME account can be
shared by multiple sites and survives rollback. File rollback cannot undo a CA
order or certificate issuance.

## Verification

Child-process tests interrupt the transaction before issuance and before the
final commit. The integration kills a CLI during its private CA handshake,
restarts the server and restores the site with the recorded ID. It also checks
application failure after issuance, idempotence, explicit rollback, SNI,
HTTP/2, aliases and renewal. [Journal tests](../../crates/barbican-admin/src/journal_tests.rs) · [HTTPS integration](../../tests/acme/site_templates.py)
