# 029. Reuse local FastCGI connections in a named upstream

Accepted 2026-12-01.

## Context

ADR 028 opens a local PHP-FPM connection per exchange. Opening and closing
a Unix socket adds measurable overhead even when PHP executes a small script.

## Decision

Allow an HTTP configuration to name a single local PHP-FPM endpoint, set
upstream idle limits and enable `fastcgi_keep_conn`. A group owns a cache
shared by its referring locations and listeners within one generation.
A checked-out connection belongs exclusively to one exchange. A successful
exchange can return it after END_REQUEST and CGI response validation. Failed
and cancelled exchanges drop their sockets. A transport failure never
triggers an automatic replay.

A timer closes idle sockets even when traffic stops. The sum of configured
FastCGI cache capacities is limited to 32. Listener admission reserves this
descriptor headroom at startup, including for caches added by reload. On a
successful reload the old generation retires its caches and closes idle
connections. Its in-flight exchanges finish on their own sockets.

## Consequences

PHP still runs each request, with the same script checks and limits. A persistent
connection can occupy a PHP-FPM child between requests. The operator must size
the pool and cache together, especially when several frontends share a pool.
Barbican shares capacity across runtime threads. nginx allocates it per worker.

[Compatibility tests](../validation.md#direct-php-fpm) · [Configuration](../configuration.md#serve-php-directly-with-php-fpm)
