# 049. Deliver coalesced static GETs from the file worker on Linux arm64

On Linux arm64 the existing shared file read wakes an HTTP task to distribute its result to the other waiting connections. For eligible ordinary static GETs, the file worker can publish directly to the waiting tasks. The generation owns a map keyed by the same host, path and encoding criteria as the existing read coalescer. Range and conditional requests retain independent handling.

A worker takes a file-read permit before it is scheduled. If all permits are occupied, new keys use the existing bounded dispatcher. The worker seals a batch before opening its file. During that read, new arrivals can form a second batch, which the worker detaches from the map before a second fresh lookup. Each permit therefore serves at most two batches. Only fully assembled responses are shared. Disconnecting the first client does not cancel other clients, and an unexpected deferred route returns callers to the regular dispatcher with their original requests.

The arm64 syscall trace and native package throughput are measured separately. The implementation is limited to the architecture for which the scheduling change was investigated.
