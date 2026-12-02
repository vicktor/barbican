# Static gallery benchmark

Run from the repository root on an unprivileged development Mac with Python 3,
Node.js 22 or newer, Chrome, and the nginx reference binary. Build the release
server first. The runner binds two temporary loopback listeners, verifies the
SHA-256 of the HTML and each local JPEG against disk on both servers, then uses a
temporary Chrome profile and a separate Node HTTP client. Both servers use the
same document root. nginx runs one worker with access logging disabled. The
interactive demo ports stay available.

```sh
cargo build --release --locked --bin barbican
python3 -B benches/gallery.py --nginx /path/to/nginx > gallery-results.json
```

Use `--chrome` or `--barbican` to override binary paths. The JSON includes
versions, asset hashes, browser navigations and individual trial summaries.

- **Browser** measures Navigation Timing through the load event in headless
  Chrome, with its HTTP cache disabled and OS file cache warm. Each navigation
  must load all four unique JPEG bodies at the expected sizes. Discard four
  warm-up loads per server, then alternate order over 40 measured loads each.
  This measures page load on localhost, including browser work.
- **Burst** measures fixed batches with a Node HTTP/1.1 client that consumes
  every response and checks status and length. A gallery client fetches HTML
  then the four JPEGs in parallel. HTML-only clients fetch just the document.
  Six rounds alternate server order and start with four warm-up operations per
  batch. Connection reuse is requested unless the case specifies fresh TCP.
  Results count completed galleries/s or HTML requests/s. These short batches
  describe burst capacity on this machine.
- **Paced** schedules 25 complete galleries/s across two 15-second windows per
  server, with at most four in flight. Latency runs from scheduled dispatch to
  the last byte of the fourth image and includes client scheduling. Reuse is
  enabled. Errors, incomplete bodies and failed preflight checks fail the run.

The client and the servers share the same CPU. Loopback, warm filesystem caches
and the current static implementation constrain comparison with production.
See [recorded results](results/).

## Persistent connection load

Pass `--connections` to the same runner for the bounded Python 3.11+ socket
client. This workload opens and checks every socket with HEAD before timing.
Each active socket downloads six full galleries, with five sequential GETs per
gallery. Idle sockets stay open and must pass HEAD again after the timed burst.
Four rounds alternate server order. Compare results within this workload since
the original gallery client fetches its four images in parallel.

Use `--nginx-workers auto` for an additional reference with a foreground nginx
master and its normal automatic worker count. The original benchmark defaults
to one nginx worker. Record both when comparing a multithreaded Barbican build
on a multicore host.

### Comparing a change at 256 active connections

Save the previous release executable before rebuilding. Pass its path to the
runner along with the new release executable and the nginx reference.

```sh
python3 -B benches/gallery.py --compare-barbican /path/to/previous/barbican \
  --barbican target/release/barbican --nginx-workers auto --nginx /path/to/nginx
```

The runner verifies all five bodies by SHA-256 on each server, counts the nginx
workers, and warms each server with one full burst. It runs all six server
orders twice. Each round uses 256 established connections, six galleries per
connection, and the same sequential GETs as the original connections test.
Pass `--long-bursts` to measure 30 galleries per socket. Compare medians of
the 12 trial rates and p95s within the same run. The command outputs individual
rounds, asset hashes, both Barbican binary hashes and host details as JSON.

Pass `--compare-active 32 128 256` to run a previous/current/nginx comparison
at all three connection counts. Each count gets a warm-up and 12 consecutive
rounds. A 35-second pause between counts lets ephemeral ports age on the
reference Mac. The single-count comparison still defaults to 256 connections.

## Debian static HTTP comparison

The manual **Debian static benchmark** workflow builds the release executable
and nginx 1.28.0 in Debian 13 on native x86-64 and arm64 GitHub runners. To
repeat it on a Linux host or Linux VM, run from a clean checkout:

```sh
docker build --build-arg SOURCE_REVISION="$(git rev-parse HEAD)" \
  -f benches/debian/Dockerfile -t barbican-debian-bench .
docker run --rm --network none barbican-debian-bench > results.json
```

Both servers run unprivileged on loopback with access logging off. nginx uses
automatic workers, and the report counts live workers. The client verifies
the SHA-256 of all five gallery assets and the 1 KiB document before timing.
At 32, 128 and 256 active connections it warms each server, then runs six
rounds, alternating which server runs first. The gallery client downloads six
complete galleries per socket and checks every status and length. The 1 KiB
client uses two wrk threads for five seconds and checks every status and body.
An incomplete response or socket error invalidates the run.

Raw JSON includes individual rates, p95 latencies, median and range, asset
and binary digests, CPU affinity, quota, kernel and userspace versions. CPU
seconds cover each client invocation, including connection setup, and sum
the nginx master and workers for the nginx measurement. The
workflow uploads the measurements before checking the release throughput
target of 90% of nginx on the 1 KiB workload at each sampled concurrency.
Gallery rates use complete galleries per second. Clients share CPU with both
servers. Use `--smoke` after the image name for a short harness check.

To compare an optimization with an earlier revision, supply its full commit
SHA as the workflow's `control_revision`. The control revision must include
the Debian benchmark Dockerfile. Each runner builds a second Barbican binary,
starts it with the same configuration, and measures all six server orders at
each concurrency. The JSON includes CPU model fields, both binary digests,
the nginx ratio and the candidate/control ratio. Locally, mount a compatible
Linux executable into the container and pass its path with `--control`.

## PHP-FPM throughput on macOS

Build a release Barbican executable and run the following command from the
repository root with Go, Python 3, PHP-FPM and the reference nginx installed.

```sh
python3 -B benches/php/measure.py --nginx /path/to/nginx --php-fpm /path/to/php-fpm > php-results.json
```

The runner uses temporary loopback ports and one Unix socket. Both servers run
the repository's PHP example from the same directory through the same 16-child
pool. nginx has 16 verified workers. This leaves the interactive example's
ports free. Each HTTP/1.1 client opens and warms its keep-alive connection before
timing, then issues one GET at a time. Six paired rounds alternate server order
at each concurrency. Each round measures 32,768 requests per server. The client
compares every successful body with the verified JSON and counts HTTP errors by
status. Transport failures or incorrect bodies abort the run. Throughput counts
successful responses only. Latency runs until the full successful body is read.

[Recorded PHP results](results/2026-12-01-m4-max-php-fpm.md)

Pass `--previous /path/to/previous/barbican` to include a second release
executable. The runner exercises all six server orders at each concurrency
against one PHP-FPM pool and records the SHA-256 of both Barbican binaries. [Three-server results](results/2026-12-01-m4-max-php-io.md)

For the latency profile, add `--fastcgi-keepalive --connections 1 32 128 256`.
This profile runs 32 PHP-FPM children and permits up to 16 idle sockets in each
frontend (one per nginx worker). The optional previous Barbican uses fresh
connections to the same pool. Between trials the runner waits longer than the
100 ms idle timeout. [FastCGI keepalive measurements](results/2026-12-01-m4-max-php-keepalive.md)

## Release resources and reverse proxy latency

The Debian benchmark and package use the same release linker invocation. The gate checks that the static and resource reports identify the same revision, architecture and Barbican executable SHA-256. A smoke run only validates the harness.

The Debian benchmark also starts fresh frontends in four alternating rounds and measures spawn to the first verified 1 KiB HTTP response. It records the binary size, idle RSS and the change in summed master/worker RSS after 256 established HTTP/1.1 connections have served one request each. Each connection is reused to verify it was still open. The reverse proxy comparison uses the same local nginx origin, 32 clients and two workers for each frontend. The wrk callback validates the status and full payload on every response. Results retain per-round values and medians. RSS growth includes allocator and page accounting effects. [Harness](debian/release_metrics.py)

The Debian package workflow accepts an optional `control_package_run` with the run ID of a verified package build. It extracts the two same-architecture executables from their packages, checks their hashes against their inventories and benchmarks both alongside nginx on the same runner. The six repetitions cover every ordering of the three servers. The paired artifacts contain the full static, proxy and memory trials, including observations for the previous package. [Package workflow](../.github/workflows/debian-package.yml)
