# 021 — Distinguish location selection from URI internal redirects

- Status: Accepted
- Date: 2026-12-01

## Context

A rewrite can change the current URI without issuing an internal redirect.
The next instruction must see the new path and query while the original
HTTP target remains available to logs and request variables. The proxy also
needs to distinguish a changed location from a retained location.

## Decision

Run the ordered rewrite steps before the content handler. A location change
from a rewrite searches the current virtual server again and consumes the
existing dispatch budget. A URI internal redirect from an index, try_files
or an error page re-enters server rewrite processing. A named redirect
enters that location directly. A break retains the existing content handler.
Record that state when calculating the request target for a proxy location.

Compile patterns using the same bounded PCRE2 settings as routing. Expand
captures against the normalized path. Keep the replacement path and its
arguments separate until constructing an external Location or origin target.
Internal paths pass through the existing bounded file-path representation.

## Verification

The [rewrite comparison](../../tests/compat/http_rewrite.py) checks status,
Location, changed and original targets, argument order, file root and origin
request paths. The loop case terminates with 500 on both daemons.
