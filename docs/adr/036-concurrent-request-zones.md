# 036. Hold connection-limit slots through frontend delivery

Use a bounded active-address table per named connection zone. Each request
acquires one slot after rewrite and trusted address resolution. An HTTP/1
exchange owns the slot through response delivery or tunnel closure. An HTTP/2
response body owns it through stream completion or cancellation. Idle sockets
do not hold slots. Dropping the last slot for an address removes the entry.

Listeners share a zone inside the daemon. A compatible reload reuses the same
table so retiring requests remain visible. A new process starts with empty
tables. Admission fails closed on capacity exhaustion. Configurations without
connection rules avoid allocating a per-request slot.

[Configuration and limits](../configuration.md#concurrent-requests-per-client) · [nginx comparison](../../tests/compat/http_connection_limits.py)
