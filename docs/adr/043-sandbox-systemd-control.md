# 043. Keep service management inside the confined daemon

The CLI binds its private control listener after the privilege drop and connects
the systemd notification datagram before installing Landlock and seccomp. Tokio
adopts the listener after confinement. The unit permits the three Landlock
setup calls and seccomp so the daemon can install its additional policy. The daemon publishes its primary symlink
after HTTP admission and before READY. The configuration checker derives and
installs the policy without creating or publishing either socket.

The runtime directory must be protected and owned by the service account.
Landlock allows opening that directory for the publication lock, creating
symlinks and removing files there. Socket creation, chmod and chown are completed
before confinement. PID permissions apply separately if it shares this directory.
The packaged path retains peer authentication and group access under ADR 023.
For supplementary membership the service grants read access to the local group
and passwd files. A custom endpoint requires only the service owner or root.

Notifications use connected writes. Seccomp denies addressed sendto calls. For
a static notified service it also denies connect and sendmsg. A notified service
with upstream connect permission handles pathname Unix destinations and scopes
external abstract sockets with Landlock ABI 9. These restrictions apply to all
workers. Service notifications and authenticated RPC do not enable binary
takeover or the ACME scheduler.
