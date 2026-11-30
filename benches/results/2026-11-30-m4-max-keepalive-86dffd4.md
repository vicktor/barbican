# HTTP keep-alive on the Apple M4 Max

Same gallery, client, release profile and nginx 1.28.0 reference as the [previous run](2026-11-30-m4-max-gallery-d762b52.md). Revisions d762b52 (previous) and 86dffd4 (keep-alive). Asset hashes and byte counts matched. Both runs used warm filesystem caches, local HTTP/1.1, and the same host for clients and servers.

## Burst throughput

Median of six short batches. Each gallery operation downloads one HTML document and four JPEGs. HTML-only rates count single requests. Reuse is requested except in the fresh TCP control.

| Workload | Clients | Old Barbican/s | New Barbican/s | Change | Old nginx/s | New nginx/s | New Barbican/nginx |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| gallery  | 1 | 1,535 | 2,174 | +41.6% | 2,140 | 2,161 | 100.6% |
| gallery  | 4 | 1,922 | 3,311 | +72.3% | 3,031 | 3,025 | 109.4% |
| gallery (fresh TCP) | 4 | 1,917 | 1,782 | -7.0% | 2,154 | 2,177 | 81.8% |
| html  | 1 | 7,032 | 11,474 | +63.2% | 16,392 | 15,920 | 72.1% |
| html  | 8 | 16,914 | 34,478 | +103.8% | 39,393 | 36,051 | 95.6% |

## Latency

Chrome used 40 cache-disabled navigations per server. Paced traffic used two 15-second windows at 25 galleries/s per server. Latencies in milliseconds.

| Server | Chrome median | Chrome p95 | Paced p95 (median of two windows) |
| --- | ---: | ---: | ---: |
| Prior Barbican | 6.00 | 8.10 | 9.43 |
| Prior nginx | 5.70 | 7.70 | 7.73 |
| New Barbican | 5.80 | 8.80 | 6.83 |
| New nginx | 5.80 | 6.30 | 6.35 |

In the four-client reuse case, the client recorded 2,808 reused sockets across 2,880 measured Barbican requests (previously zero). This counts requests issued over an existing socket. All 32,460 synthetic requests passed status and byte-length checks. Both servers passed byte-for-byte preflight and all 80 browser navigations.

The runs took place at different times. Compare the contemporaneous nginx control and fresh-TCP case when interpreting changes. These short bursts do not establish sustained capacity on Linux or over TLS.

[Raw results](2026-11-30-m4-max-keepalive-86dffd4.json) · [Method and command](../README.md)
