# 020 — Evaluate assignments in request-local rewrite order

- Status: Accepted
- Date: 2026-12-01

## Context

An assignment may read a header, an earlier assignment, or a cached map.
The same request can change locations before building its upstream headers.
Sharing the rendered response of requests with different variables can
return one caller's content to another.

## Decision

Compile assignments and conditional returns into an ordered list per scope.
Reserve slots for declared names during configuration loading. Store the
assigned values and lazy map results in the HTTP request extensions. URI
redirects re-run server steps. Named redirects continue with location steps.
Restore the same state when processing an upstream error page.

Use the same variable resolver for rewrite expressions, upstream headers and
hash keys. Configurations with request-specific rewrites evaluate each GET
independently. Route-only rewrites retain pending-read sharing for callers
with the same Host and URI.

## Verification

The [set comparison](../../tests/compat/rewrite_set.py) exercises proxy and
static-only configurations, map caching, location changes and concurrent
callers requesting the same path with different header values.
