# 045. Derive loopback TCP grants for uwsgi and SCGI applications

A sandboxed uwsgi or SCGI location grants the loopback destination port from
its compiled application endpoint. These protocols reuse the Landlock network
rules, address-family seccomp restrictions and reload comparisons used for
TCP PHP-FPM in ADR 040. Both share the port granularity of the Linux grant.

The local Debian ARM64 comparison ran without capabilities on Landlock ABI 8.
A reload requesting a different SCGI port required a restart and the worker
continued to serve the original application. Unix application sockets require
a separate ABI 9 comparison before enabling inode grants for these protocols.
