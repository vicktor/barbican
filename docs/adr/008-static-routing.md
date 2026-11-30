# 008 — Select static files within a compiled virtual server

One unprivileged listener serves multiple virtual hosts. Compile literal names,
wildcard tables, prefix priorities and ordered PCRE2 patterns before listening.
Pin each distinct configured root path once and share the existing response
and file-read limits across all hosts. Each request selects a server, including
requests arriving over an already-established connection.

Routing and file lookup run together in the bounded blocking pool. They consume
the same once-decoded path. Index processing can reselect the location within
the same server. Pending full GETs include the normalized host in their key
when multiple servers are present. This extends the sharing rule in ADR 007.

ADR 003 chose PCRE2 and requires match, depth and heap limits. JIT ignores the
interpreter's depth and heap budgets, so this implementation uses the interpreter
on both platforms. Each match has limits of 10,000 match steps, depth 256 and
512 KiB of match heap. A match-limit error ends the request with 500. Configuration
cannot override these limits. Patterns are bounded to 4,096 bytes, with up to 32
regex names per socket, 32 regex locations per level and 1,024 total file scopes.
Revisit JIT only with equivalent enforceable budgets and measured benefits.

The nginx differential exercises per-request host isolation, precedence at
nested levels, platform case handling, index re-selection and representation
headers. Debian release and sustained-load gates remain in the phase roadmap.
