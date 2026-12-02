# 047. Share TCP listener ownership across HTTP and stream

A stream socket can accept a protocol that sends the first byte from the server. Select its handler from the configured listening address before reading any client input. The HTTP and TCP handlers share descriptor admission, socket activation, binary handoff, PID ownership, and generation publication. A successful reload changes the handler for new accepts while admitted connections retain their original upstream. Graceful shutdown waits on the same connection permits.

The stream compiler validates its own directive contexts. It accepts numeric loopback endpoints, inherited connect and idle timeouts and ordered client IP access rules. The idle clock advances on progress in either direction. A stream-bearing configuration currently requires the daemon sandbox to be off. The strict check diagnoses unsupported combinations before binding.


For UDP, each admitted client address owns a connected origin socket and a bounded two-datagram queue. Existing sessions retain their origins across reloads on the same address. A removed listener stops admitting clients and lets outstanding replies drain to its idle deadline. The daemon refuses binary handoff while it owns datagram listeners.
