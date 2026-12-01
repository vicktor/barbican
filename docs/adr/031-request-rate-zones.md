# 031. Share bounded per-client rate zones

Accepted 2026-12-01.

## Decision

Compile a literal rate per second or minute for each named HTTP zone with
the binary remote address as its key. A scope can use one inherited limit.
The supported modes admit immediately or return 503. Configurations that
would delay a request fail the strict check.

Keep the per-address debt and an age index in memory in barbican-limits.
Each zone reserves a conservative client count from its byte budget, allocates
entries on demand and can evict an old entry when full. Total zone budgets
are limited to 64 MiB per configuration. One process shares the same zone
among its listeners and retains it across a reload when name and size match.
Process replacement starts with fresh state.

Apply the rule after rewrites and trusted address resolution, before content
or file lookup. A request undergoing an internal redirect is charged once.
Coalescing concurrent file reads must preserve each request's admission decision.
The WordPress template sets one named zone for its login and all aliases.

## Verification

The generated WordPress site matched nginx for per-address bursts, independent
clients and reload continuity. Timed unit tests cover rate recovery.
[nginx request limits](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html) · [Integration](../../tests/admin/wordpress_site.py)
