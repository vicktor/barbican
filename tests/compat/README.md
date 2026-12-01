# Configuration differential checks

Build Barbican, then run:

```sh
cargo build --locked --bin barbican
python3 tests/compat/config_syntax.py --nginx /path/to/nginx
```

The harness requires a real nginx with HTTP TLS and built-in stream/ssl_preread,
plus the openssl command for an ephemeral test certificate. It never starts a
server during the configuration checks. Both tools receive identical files; Barbican additionally gets the
explicit lenient policy through -g. No runtime directive is marked compatible
on this evidence. Errors must have equal filenames and line numbers, not merely
both fail. Include -T output must match byte for byte. Failed infrastructure or
missing binaries fail the harness instead of silently skipping.

Linux CI builds a checksum-pinned nginx 1.28.0 with
`scripts/build-nginx-reference.sh`. It is a historical parser reference only;
do not deploy it. Barbican does not link OpenSSL. These are original test cases,
not copied nginx-tests cases. Add multiple nginx versions, more malformed input,
libc-glob edges and full semantic differentials before claiming compatibility.

For the first phase 2 static slice, run `python3 tests/compat/static_http.py
--nginx /path/to/nginx` from the repository root as an unprivileged user. This
harness starts each server in turn on the same temporary loopback port and
serves the same document root with the same site configuration. It checks GET
and HEAD, content types, status codes, lengths, exact bytes and edits on disk.

The same command runs the static range and precondition differential in
`conditional_http.py`. It compares status lines, representation headers and
bytes for GET and HEAD on fixed-mtime files, then checks keep-alive and a
same-size atomic file replacement. Multipart boundary tokens and server names
in error footers are normalized, including their effect on Content-Length.

The same entry point runs `routing_http.py` against two configurations with
nine virtual hosts each. Every positive case identifies the expected file by
its bytes. The harness also compares representation headers, changes Host on
one persistent connection, and fetches identical paths concurrently across hosts.

The static HTTP command also compares combined access logs byte for byte.
Both processes run in the same time zone and clock second. The fixture checks
append behavior, destinations, escaping and transmitted body lengths, including
identical records for GET and HEAD of a custom 404 document. It waits
for the readiness probe to finish logging before starting the measured connection.

The same command runs `reopen.py`, comparing PID publication and cleanup,
two log destinations across rename and SIGUSR1, and recovery from a missing
log directory on a single keep-alive connection.

`shutdown.py` compares fast and graceful shutdown during a backpressured
1 MiB download, including listener closure, idle keep-alive and PID cleanup.

`reload.py` tests old and new content across a successful HUP and checks
observable rollback after parse, resource-open and listener-bind failures.

`alias_http.py` compares URI-to-file replacement, nested locations, and MIME types after index redirects.

`try_files.py` compares ordered filesystem probes, query handling, named and URI fallbacks and redirect loops.

`return_http.py` compares rewrite-phase responses, internal routing, conditional requests and 444 closes.

`error_page.py` compares status, headers, body and log destination for local, named, external and recursive error handlers.

`error_log.py` compares implicit and explicit log destinations, thresholds, rotation, keep-alive disconnects and errors raised during internal redirects.

The listen backlog comparison reads the effective TCP accept queue using `ss`
from iproute2 on Linux and exercises configuration and reload on macOS.

Run `python3 tests/compat/binary_upgrade.py --nginx /path/to/nginx` for the
SIGUSR2 differential. It starts private copies of nginx and Barbican on two
ports, replaces each executable and checks failed upgrades, successor exit and
takeover while a download is in progress. Use `--barbican` to choose another build.
On Linux, `--root-start` compares service credentials, two low ports and denial
of a root-only file during the same upgrade scenarios. Run this mode as root.
