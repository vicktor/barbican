# 007 — Share queued reads for concurrent full static GETs

## Context

Multiple clients frequently request the same image while the bounded filesystem
pool is busy. Each independent request otherwise resolves the same path, opens
the same file, reads the same bytes and constructs the same validators.

## Decision

Within a configured site, ordinary GETs for the same encoded file path can
join a pending read. Close the group before its first filesystem lookup. The
existing descriptor-relative lookup and representation handler produce the
response. Each connection owns its response headers and applies its own
keep-alive decision. The immutable body bytes can be shared until the clients
finish writing. HEAD, Range and conditional requests use their own reads.

The response limit bounds the number of waiting clients. The table holds weak
references and prunes abandoned keys. Each blocking job keeps its file permit
until it finishes, including after a timeout. A surviving waiter can restart
an initializer whose client has gone away.

## Consequences

An edit or rename completed before a new GET is visible through a fresh lookup.
There is no retention window after opening a file. Different paths and requests
arriving after the group closes perform independent work. Future routing,
authorization and content negotiation must identify the same effective static
representation and access policy before allowing requests to join.

## Verification

Exercise cancellation, file replacement, concurrent ranges and connection reuse.
Compare the same gallery at multiple connection counts. The local macOS results
cover bursts with shared files. The Debian sustained-traffic gate remains open.
