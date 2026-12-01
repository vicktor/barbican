# PHP-FPM latency with persistent backend connections on macOS

On an M4 Max, the same PHP page ran through Barbican with a fresh backend
socket per request (78495bb), Barbican with opt-in FastCGI keepalive, and
nginx 1.28.0 with FastCGI keepalive and 16 workers. All three used the same
32-child PHP-FPM 8.6.0 pool over a Unix socket. The earlier I/O report used
16 PHP children. The fresh-socket control below ran alongside the new builds.

| HTTP connections | Fresh Barbican p50 (ms) | Persistent Barbican p50 (ms) | nginx p50 (ms) | Barbican p50 reduction vs fresh | Persistent Barbican / nginx p95 (ms) | Fresh / persistent Barbican / nginx successful req/s |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.104 | 0.093 | 0.079 | 10.0% | 0.109 / 0.092 | 9,340 / 10,498 / 12,466 |
| 32 | 0.546 | 0.455 | 0.439 | 16.8% | 0.852 / 0.984 | 55,353 / 64,363 / 61,254 |
| 128 | 2.139 | 1.766 | 1.375 | 17.4% | 2.377 / 3.779 | 58,257 / 69,889 / 69,401 |
| 256 | 4.147 | 3.538 | 2.816 | 14.7% | 4.306 / 7.010 | 60,986 / 70,278 / 68,687 |

Each cell is the median of six round-level measurements. Each round sent 32,768
requests per server, in a different server order. Persistent Barbican had a
lower p95 in every paired round at 32, 128 and 256 connections. Its successful
throughput exceeded nginx in six, three and four of six rounds respectively.
The 0.7% throughput difference at 128 connections was within run-to-run
variation. nginx had the lowest p50 in every paired round.

Both Barbican versions correctly served all 786,432 measured requests per
server. nginx returned 14,179 HTTP 502s out of 196,608 attempts at 256
connections (7.21%) and zero errors at lower concurrency. Its error log
recorded refused upstream connections. Throughput counts successful full
responses per second. Percentiles use successful responses only.

## Measurement conditions

The client issued sequential HTTP/1.1 GETs per connection against
`/?name=Victor` and compared each successful response with the same verified
PHP-generated JSON. Both persistent frontends could retain up to 16 idle
backend sockets, one per nginx worker and 16 shared in Barbican. Both used
a 100 ms idle timeout and 1,000 requests per backend connection. The runner
waited 250 ms before each trial so the other frontend released idle PHP-FPM
children. The local interactive demo uses a separate pool.

In a separate instrumented fresh-socket run, with one active HTTP connection,
median script verification and parameter preparation took about 5 µs, and
the FastCGI exchange took about 47 µs including PHP execution. These stage
measurements are diagnostic and were excluded from the timed release builds.

[Raw rounds and binary hashes](2026-12-01-m4-max-php-keepalive.json) · [Reproduction](../README.md#php-fpm-throughput-on-macos) · [Previous fresh-socket comparison](2026-12-01-m4-max-php-io.md)
