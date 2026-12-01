# PHP-FPM throughput on the M4 Max

nginx 1.28.0 completed between 2.01 and 2.39 times as many successful PHP
requests per second as Barbican ee6a1ba. At 256 connections, nginx also
returned 502 for 19.39% of requests. Barbican returned the expected PHP page
for all 589,824 measured requests.

| Active connections | Barbican successful req/s | nginx successful req/s | Barbican p95 (ms) | nginx p95 (ms) | Barbican 502s | nginx 502s |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32  | 30,217 | 61,762 | 1.31 | 0.94 | 0 | 0 |
| 128 | 29,143 | 69,699 | 4.83 | 2.71 | 0 | 0 |
| 256 | 29,679 | 59,715 | 9.31 | 5.37 | 0 | 38,119 |

Each row covers 196,608 measured requests per frontend. Throughput and p95 are
medians of six rounds. The p95s describe successful responses only. nginx's
error log recorded connection refusals at the shared Unix socket during the
run, including warm-ups. The macOS listen backlog ceiling was 128. Barbican's
successful throughput remained close to 30,000 req/s across all three loads.
This test measures the complete HTTP-to-PHP path and does not isolate a
specific Barbican bottleneck.

Both frontends shared a 16-child PHP-FPM 8.6.0 pool, document root and PHP
configuration. nginx used 16 workers. Each GET to `/?name=Victor` went through
the directory index and executed the example PHP script, which returns a small
JSON body. The client verified every HTTP 200 body. Clients, pool and servers
ran on one Mac using HTTP/1.1 keep-alive and warm caches. The interactive demo
uses a separate two-child TCP pool. Applications dominated by database or
external service calls need their own measurements.

[Raw rounds and host metadata](2026-12-01-m4-max-php-fpm.json) · [Reproduction](../README.md#php-fpm-throughput-on-macos)
