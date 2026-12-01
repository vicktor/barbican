# 025 — Native renewal profiles and Certbot migration

The owner approved a private JSON v1 profile per managed certificate. Record the ACME directory, DNS names, challenge method, renewal key algorithm and references to external credentials. Keep secrets in separate private files. Reject unknown versions before mutation. Preserve the CA identity across renewals.

Import copies a matching leaf, chain and private key from one numbered Certbot archive revision. Read the original renewal configuration and leave Certbot's account, hooks, live links and archive intact. The first Barbican renewal uses its own ACME account. Subsequent replacements may link to the certificate issued by that account. Operators can retire the original scheduler after verifying the cutover.
