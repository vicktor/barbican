# 004 — One multithreaded process

- Status: Accepted
- Date: 2026-11-30

## Context

We need atomic reload, low idle memory, privilege separation and Linux service
integration. nginx master/worker settings do not dictate Barbican internals.

## Options

A master plus independent workers, or a single multithreaded process supervised
by systemd. The former improves crash isolation at the cost of IPC and shared
state. The latter reduces duplication but makes a process crash service-wide.

## Decision

Start with one multithreaded process. Prefer systemd socket activation or an
unprivileged service with CAP_NET_BIND_SERVICE. If starting as root, open required
resources and permanently drop privileges before accepting requests. Compile and
validate a new immutable configuration before atomically publishing its generation;
existing requests retain the old generation. systemd supervises crashes.

## Consequences

worker_processes and worker_connections can eventually be accepted with a notice,
but cannot silently imply isolation or limits. No forking after runtime startup.
SIGHUP reloads, SIGQUIT drains, TERM/INT stop, USR1 reopens logs. SIGUSR2 needs
safe socket inheritance, readiness handshake and rollback; no hot-upgrade support
is claimed until demonstrated. Sandbox changes during reload need explicit policy.

## Validation and revisit criteria

Stress reload with in-flight requests, failed config/resource updates and failed
upgrades. Verify old generations release resources, dropped privileges cannot
return, and systemd readiness reflects actual listeners. Reconsider multi-process
isolation if measured resilience or CPU scaling requires it.

## Sources

- https://nginx.org/en/docs/control.html
- https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html
- https://docs.rs/arc-swap/latest/arc_swap/
