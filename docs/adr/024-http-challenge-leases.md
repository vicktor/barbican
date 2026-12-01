# 024 — HTTP-01 publication on configured virtual hosts

Extends [ADR 023](023-local-administration-control.md) for phase 4.

An authenticated publisher opens one Unix stream per proof. Its request includes the DNS name, token and key authorization. The daemon checks the proof structure, requires a matching plaintext virtual host and acknowledges publication on the active generation. A disconnect or a five-minute deadline releases the lease. A maximum of 100 simultaneous proofs leaves separate capacity for status and reload requests.

Plaintext listeners serve only an exact GET path with the matching Host. Lookup consults the listener’s configured server names on each challenge request. Unmatched traffic uses its ordinary route. The in-memory table spans configuration reloads. A process restart discards proofs and the ACME client must retry validation. No webroot permissions or changes to shared site files are needed.

The local Pebble test covers issuance, renewal, revocation, lease limits, virtual host isolation and a change of server name during reload. [Integration test](../../tests/acme/daemon_http.py)
