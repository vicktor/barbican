# 048. Keep filesystem workers available for filesystem operations

ADR 008 sends location selection and static file access to a bounded blocking pool. An HTTP reverse proxy can avoid waiting for a file worker when the selected location has a proxy_pass and the compiled configuration has no rewrites, returns or error redirects. The normal router still runs its address checks, request limits, authentication, header handling and upload gates. Password verification remains deferred to blocking work.

All other requests retain the blocking lookup and its existing admission and cancellation rules. The frontend response semaphore applies on both paths. Idle HTTP/1 connections discard consumed request buffers. A readiness poll copies new bytes into the request buffer only when they arrive, preserving pipelined input and the original idle deadline.
