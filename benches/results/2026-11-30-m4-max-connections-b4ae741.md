# Persistent connections and static serving on Apple M4 Max

Revision b4ae741. Same Mac, HTTP/1.1 loopback, release profile and five gallery files (977,991 bytes) as the original test. Each pair ran separately with alternating server order. nginx 1.28.0 had one worker in the original configuration and 16 observed workers with worker_processes auto. Each row below compares contemporaneous runs.

## Original gallery benchmark repeated

Four gallery clients, HTML then four parallel JPEG requests per client, six alternating batches. Browser load-event measurements use 40 uncached navigations per server, after warm-up.

| nginx configuration | Server | Galleries/s | Gallery p95 ms | Chrome median ms | Chrome p95 ms |
| --- | --- | ---: | ---: | ---: | ---: |
| single | Barbican | 3,326 | 2.05 | 5.75 | 9.90 |
| single | nginx | 2,879 | 2.28 | 5.95 | 9.40 |
| auto | Barbican | 3,477 | 1.99 | 5.80 | 9.60 |
| auto | nginx | 3,691 | 1.99 | 5.70 | 10.80 |

## Established connections

Each active socket downloads six galleries, five GETs in sequence per gallery. A HEAD preflight confirms each connection is accepted. All parked sockets must then answer another HEAD on the original connection after the burst. The table shows median throughput and median of per-round p95 across four rounds. The Python client and sequential request pattern differ from the original benchmark above.

| nginx configuration | Active | Idle | Barbican galleries/s | nginx galleries/s | Relative rate | Barbican p95 ms | nginx p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| single | 32 | 0 | 4,622 | 3,340 | 138.4% | 8.03 | 10.91 |
| single | 128 | 0 | 4,402 | 3,412 | 129.0% | 34.68 | 39.25 |
| single | 256 | 0 | 4,081 | 3,375 | 120.9% | 71.17 | 78.60 |
| single | 128 | 256 | 4,289 | 3,379 | 126.9% | 34.52 | 39.12 |
| auto | 32 | 0 | 4,623 | 4,985 | 92.7% | 8.34 | 7.02 |
| auto | 128 | 0 | 4,232 | 4,737 | 89.3% | 34.80 | 29.56 |
| auto | 256 | 0 | 4,045 | 4,404 | 91.8% | 72.38 | 63.22 |
| auto | 128 | 256 | 4,155 | 4,475 | 92.8% | 35.71 | 32.04 |

All measured requests completed with the expected status and response length. The original client also verified SHA-256 hashes and browser image loads. The scale test confirmed 384 simultaneously established sockets in the mixed case; it does not establish a maximum or a sustained Internet service capacity. The client shares this host with both servers. No TLS or cold-storage traffic was measured.

With many established connections, Barbican outperformed the single-worker reference. nginx with automatic workers sustained higher burst throughput at every measured concurrency level. The next performance work should profile the file reads, request scheduling and response writes under the automatic-worker comparison.

[Raw results](2026-11-30-m4-max-connections-b4ae741.json) · [Keep-alive change in isolation](2026-11-30-m4-max-keepalive-86dffd4.md) · [Reproduction](../README.md)
