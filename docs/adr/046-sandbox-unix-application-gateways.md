# 046. Pin pathname sockets for uwsgi and SCGI applications

A sandboxed uwsgi or SCGI location using a Unix socket grants Landlock
RESOLVE_UNIX on the socket present at startup. The permission policy reuses
the endpoint type and inode checks already used for Unix PHP-FPM pools.
The worker requires ABI 9. Operators start the backend before the frontend
and restart the frontend to authorize a replacement inode.

The comparison on the Mac used an emulated Debian ARM64 kernel 7.3.6,
nginx 1.28.0 and an unprivileged frontend. Both protocols returned the same
status, headers and body on their original sockets. Replacing the inode
returned 502 only in the confined worker, which also refused the proposed
reload. Restoring the original socket restored service. The real uWSGI Python
application also passed. [Protocol comparison](../../tests/compat/application_gateways.py)
