# 041. Confine TCP HTTP upstreams and response spooling

HTTP origins reuse the TCP port rules from ADR 040. Direct origins and enabled
peers in named groups contribute socket families and addresses to the startup
policy. Changing this set requires a restart. Landlock enforces the destination
port across IP addresses. The proxy selects the configured peer address.

A location with a nonzero temporary file limit requires an existing dedicated
spool directory. Its Landlock rule permits opening directories and creating,
reading, writing and unlinking regular files. Sharded layouts additionally
permit creating directories. Seccomp permits positional writes for spooling
and directory creation for sharded layouts. The daemon keeps spool grants
disjoint from read-only resources, logs and PID directories.

The differential exercises slow clients with six storage policies, cancellation
and graceful quit. A separate configuration check rejects a spool under logs.
