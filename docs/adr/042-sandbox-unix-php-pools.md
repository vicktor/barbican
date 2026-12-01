# 042. Pin PHP-FPM pathname Unix sockets

A sandboxed frontend grants Landlock's `RESOLVE_UNIX` on each configured
PHP-FPM socket inode. Opening the rule checks the device and inode collected
from the configuration. The socket file must exist before service startup.
Unsupported kernels fail strict validation and startup.

Seccomp admits Unix stream sockets and connect for this profile. Landlock
restricts external abstract sockets and handles TCP connect even when the
configured TCP port set is empty. Static and TCP-only profiles keep their
existing kernel requirements.

Replacing a socket at the same pathname creates a different grant. Reload
preserves the current generation and requires a restart to admit the new
inode. This makes pool replacement an explicit deployment step.
See the [Linux 7.1 Landlock interface](https://docs.kernel.org/7.1/userspace-api/landlock.html).
