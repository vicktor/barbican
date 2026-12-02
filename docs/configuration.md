# Configuration implementation scope

## APIs and source preservation

barbican-config exports lex, parse, parse_with_limits, load and load_with_globals. Syntax parsing is
independent of directive semantics and filesystem I/O. Words are byte vectors:
nginx does not require UTF-8. Quoting and escape decoding are nginx-shaped, not
shell parsing. Variables and PCRE patterns remain unevaluated. Source retains
all raw bytes and Span uses half-open byte ranges with one-based line/byte-column
positions. Comments and managed markers remain in source even though they are
not semantic AST nodes. This enables future range-based administration; no
editing, transaction or rollback implementation is claimed yet.

Includes expand in place, in deterministic path order. The -p prefix resolves a
relative -c path; relative includes use the resulting main file's directory,
including when a nested include resides elsewhere. Missing globs match no files;
missing literal files fail. Canonical paths detect active recursion (including
symlinks), while repeated nonrecursive includes still expand repeatedly. -T dumps
unique loaded filenames in encounter order with unmodified bytes.

## Current default limits

| Resource | Limit |
| --- | --- |
| Source bytes per file | 4 MiB |
| Total bytes read, including repeated includes | 16 MiB |
| nginx-style scanning buffer for parameters and comments | 4096 bytes |
| Tokens per file | 100,000 |
| Block nesting, including expanded blocks | 128 |
| Active include depth | 32 |
| Total file reads / glob matches | 1024 |
| Directory entries examined across all wildcard expansions, including repeated scans | 100,000 |
| Total expanded directives | 100,000 |

Library callers can tune limits; recursion still has hard caps. Oversized input
returns a located error. Configuration files are trusted administrator input:
this is not a filesystem containment sandbox. Symlink/change races and snapshots
for privileged administration require further design in phase 4. Normal reads
are limited even if file contents grow after metadata was checked.

## CLI policy and intentional limitations

-t validates loading plus the implemented policy; -T additionally dumps sources.
-c and -p accept joined or separate values. The loader expands -g directives
before the main file. Its includes use the main file's directory and share the
same byte, file and expanded-node budgets. A block must be placed in a file.
The -T output includes files reached through -g in first-encounter order.
An include is processed when its header is complete, before the next directive
in the same source is read.
-q hides successful summaries but preserves warnings/notices. -v/-V, -h/--help
are available. The CLI uses exit 0 for a completed check and exit 1 for errors.
`-s reopen` sends SIGUSR1 to the running server. Use `-s stop` (TERM) to stop immediately or `-s quit`
(QUIT) to close the listener and finish responses already in progress. Idle
connections close during draining. A subsequent stop can interrupt a drain.
Use `-s reload` (HUP) to reread the startup configuration, includes and globals.
New connections use the new routes once their roots, logs and all listeners are ready.
Downloads on the previous generation finish under their original limits.
The command acknowledges signal delivery. Consult the server log for a reload
error, including a failed listener bind. A failed reload keeps serving the
previous generation. Administration commands are scheduled for later phases.

Strict is the default. Serving directives outside the implemented static
scope fail with their source and an alternative.
barbican_compat lenient at top level, including through -g, downgrades unsupported
semantics to warnings, not syntax errors, I/O failures or malformed policy. A
notice identifies syntax/loading-only checks. worker_processes and
worker_connections check context, argument count, duplicates and integer range
before emitting ignored notices. A malformed header is located at the semicolon
or opening brace, including when it appears on another line.
Rows inside map, geo and types are data. The static compiler interprets types
rows as MIME mappings. HTTP map and geo variables can supply proxy request headers. Arguments are omitted from compatibility diagnostics
to avoid printing credentials. -T intentionally exposes configuration contents,
as nginx does, and should not be published for secret-bearing configurations.

Wildcard expansion compares filename bytes, preserves literal separators in dump
headers and sorts paths by byte order. A star matches within one path component.
Dotfiles need an explicit leading dot. The nginx differential covers escapes,
bracket ranges, named classes, malformed brackets, non-UTF-8 patterns and nested
wildcards. Darwin and glibc differ on named classes. Linux tests also exercise
raw matched filenames on filesystems that support them. Linux rejects collation
and equivalence expressions with a located suggestion to list filenames or
bytes explicitly. On Darwin, the matcher follows the platform's ordinary
bracket behavior for the two reference cases. Escaped brackets remain literal.

Structural and include errors follow source order. Semantic validation runs
after loading the expanded tree, so a syntax error can precede an earlier
unsupported directive in the diagnostic output. Barbican also limits resource
use and omits secret-bearing argument previews in diagnostics. These limits apply
to this configuration checker and its demonstrated corpus.

## First static server

The [runnable example](../examples/static/nginx.conf) uses an empty `events`
block and one `http` block containing one `server`. Specify a numeric loopback
address and a port of at least 1024. Set a literal `root` in the HTTP or server
context. Relative roots resolve under the command-line prefix. `index` accepts
up to 128 ordered literal ASCII filenames per scope and defaults to `index.html`.
For example, `index home.html index.htm;` tries `home.html` first. Repeated
`index` declarations append locally, and a child declaration replaces the
inherited list. Selecting a later candidate preserves the query string when
Barbican looks up the location for the selected URI. `default_type` supplies the
media type for unknown extensions and defaults to `text/plain`. Both settings
can be inherited from `http`. Without a configured `types` table, the built-in
extensions are `html`, `gif` and `jpg`. A GET reads the current regular file. A HEAD returns its headers.

Start the foreground process as an unprivileged user. HTTP/1.1 connections allow up to 1,000 sequential requests with a 15-second
idle timeout. The process admits up to 512 connections (fewer when the soft
descriptor limit requires headroom), 32 concurrent responses and eight concurrent file reads on Linux. On macOS, the file-read limit is four when the initial configuration includes PHP-FPM and two otherwise. Idle connections release their response permits. Explicit close requests and invalid request headers end reuse. A directory URL ending in a slash resolves the configured index.
A slashless directory request returns 301 to its public URL with a trailing slash and the original query. Requests below the configured
root refuse symlinks. Files larger than 1 MiB return 413. The daemon applies
strict configuration checks even when the operator used lenient mode for `-t`.

## Static routing

Each server can declare one or more numeric loopback sockets. Only servers
declaring the local address and port participate in Host selection. On each
socket the first server is the default unless one declaration includes
`default_server`. The same hostname may serve different roots on different ports, or on IPv4 and IPv6 loopback at the same port. Use brackets around the IPv6 address, for example `listen [::1]:18081;`.
Host matching ignores ASCII case, the port and one trailing dot. Exact names
win, followed by the longest leading wildcard, the longest trailing wildcard
and the first matching regex in declaration order. `.example.test` covers the
apex and subdomains. An HTTP/1.0 request without Host can match the empty name.
HTTP/1.1 requires Host. Request targets use origin form.

```nginx
events {}
http {
    root html;
    server {
        listen 127.0.0.1:18081 default_server;
        server_name gallery.test;
    }
    server {
        listen 127.0.0.1:18081;
        server_name archive.test *.archive.test;
        root archive;
        location ^~ /photos/ { root media; }
        location = /photos/cover.jpg { root covers; }
        location ~* [.]dat$ { default_type application/octet-stream; }
    }
}
```

With the indicated directories in place, a GET for `/photos/cover.jpg` on
`archive.test` reads `covers/photos/cover.jpg`. The same URL on `gallery.test`
reads `html/photos/cover.jpg`. Relative roots resolve against `-p`.

Location selection uses decoded path bytes, merges adjacent slashes, removes
single-dot components and excludes the query. Existing path restrictions apply
to the lookup, including rejection of parent traversal and encoded separators.
An exact location terminates the search. Otherwise each level explores its
longest literal prefix, then tries its regexes in declaration order unless that
prefix has `^~`. A nested exact or regex match terminates the outer search.
Darwin uses case-insensitive ASCII literal comparisons and caseless location
regexes, following the nginx Darwin build. On Linux, literal matches and `~`
are case-sensitive and `~*` is caseless.

File settings inherit independently from HTTP to server to nested location.
A directory with a local index checks the original index file and selects a
location again for its full URI. Named locations can be reached through `try_files` and `error_page`.
Conflicting explicit names on the same socket fail strict validation.

## MIME tables

Place `include mime.types;` inside `http` to load a standard nginx file
containing a `types { ... }` block. An include inside a `types` block instead
loads rows such as `image/svg+xml svg svgz;`. Relative includes follow the
main configuration directory. Literal media types use the form `type/subtype`
without parameters. File extensions are ASCII tokens matched case-insensitively
against the final filename extension.

A server or location inherits its parent's table until it declares a local
`types` block. Multiple blocks at the same level contribute to one table in
source order. For a duplicate extension Barbican warns and uses the last
declaration. An empty local table makes all extensions fall back to
`default_type`, which is inherited independently. For example, this location
serves every file with the specified media type.

```nginx
location /downloads/ {
    types {}
    default_type application/octet-stream;
}
```

## Combined access logging

HTTP servers default to `access_log logs/access.log combined;`. Paths are
relative to the `-p` prefix unless absolute. The parent directory must exist
and be writable as needed. Strict `-t` and startup open the declared files
for appending, creating missing files. Destinations must be regular files
with a non-symlink final component.

```nginx
access_log logs/site.log combined;
access_log logs/second-copy.log;
location /health/ { access_log off; }
```

These declarations belong inside a server. An HTTP, server or location block
inherits its parent's destinations until it declares its own. Multiple paths
at one level each receive a copy. `off` suppresses logging at that level.
Directory index redirects log in the final location and preserve the original
request line. Requests rejected before HTTP routing use the default server.
This release supports the built-in combined format and literal file paths.
Custom formats, syslog, buffering and conditional logging remain pending.

### PID file and log rotation

Use one main-context `pid run/barbican.pid;` directive to select the PID file.
Relative paths resolve against `-p`. The default is `logs/nginx.pid`. Create the
parent directory first and keep it under the service account's control. Use a
separate prefix or PID path when running nginx and Barbican on the same host.
For a supported static configuration, `-t` can create an empty PID file and
preserves the contents of an existing one. Startup writes the foreground
process ID, and shutdown via TERM or Ctrl-C removes its PID file.

Rename the active log, then run `barbican -p PREFIX -c CONFIG -s reopen` with
the same configuration and global PID setting as at startup. The command returns
after delivering SIGUSR1. The server opens each configured file for append,
creating it if necessary. If a destination cannot reopen, its requests keep
going to the previous file descriptor. Restore the directory or permissions and
run the command again. Existing HTTP connections stay open throughout.

Use `listen 127.0.0.1:18081 backlog=64;` to set the pending connection queue.
A positive decimal value up to 2147483647 is accepted; the OS caps the
effective queue at its system limit. Set socket options on one declaration
for a shared address. A reload applies backlog changes to the listening
socket. Removing the option on Linux restores 511, subject to the kernel cap.
At socket-activated startup, an omitted backlog preserves the manager's queue.

The `listen` parameter `sndbuf=32k` sets the send buffer for connections
accepted on that listener. Specify it once across virtual hosts sharing the
address. Positive sizes use bytes or a case-insensitive k/m suffix.

### Linux service credentials

With `user www-data;` or `user www-data www-data;`, a root-started CLI binds
the configured loopback socket before dropping credentials. Omit the group to
use the group with the same name as the user. Root startup requires an explicit
non-root identity. The daemon initializes supplementary groups, sets real,
effective and saved IDs, and verifies that it retained no process capabilities.
It opens the roots, logs and PID file under the service account. Provide writable
log and runtime directories and readable config/includes for reload. Account
changes require a restart. An already unprivileged process warns when ignoring
`user`, as nginx does. The packaged dynamic-user service requires no `user`
directive. Privileged port availability for direct unprivileged binds follows
the host's kernel policy.

### Static aliases

Inside a location, `alias` replaces its matched prefix. For example,
`location /photos/ { alias /srv/gallery/; }` serves `/photos/one.jpg` from
`/srv/gallery/one.jpg`. Preserve the trailing slash on both directory paths.
An exact or regex location can also serve a single literal file. Relative
targets resolve under `-p`. A child location inherits the mapping unless it
declares another alias or root. The media type follows the selected URI.
Slashless directory aliases redirect to the public URI with a trailing slash.

Regex locations can use numbered captures (`$1` through `$9`) or named
captures (`$name` or `${name}`) after a fixed directory prefix.
For example, `location ~ ^/images/(.+)$ { alias /srv/photos/$1; }` looks up
the captured filename relative to the open photos directory. Captures retain
the original case and decoded bytes. Expanded paths have the same 8 KiB limit
and component checks as other static paths.

### Ordered file and directory probes

Use `try_files $uri $uri/ =404;` in a server or location. Each candidate is
checked under the effective root or alias. A trailing slash on the configured
candidate tests for a directory. The first matching file uses the current
location's media types and logging. A matched directory follows the usual
slash redirect and index rules. Child locations have their own probe list.

The final argument can be an HTTP status, an absolute URI with an optional
query, or a server-level named location such as `@fallback`. An internal URI
redirect runs location selection again and uses the new query. A named fallback
retains the request URI and query. Both share the ten-internal-redirect limit
with index redirection. For example, `try_files $uri /index.html?$args;`
preserves the query when falling back to an HTML entry point.

Static expressions accept literals, `$uri`, `$document_uri`, `$args`, and
`$query_string`, including braced variables. Start candidates with a slash or
a supported variable. Use one to 128 candidates. Each expanded path is limited
to 8 KiB. Supported final status codes are 200–599 excluding nginx's internal
444 and 494–499 codes. Other variables, including FastCGI variables, require
their respective runtime features.

### Terminal responses and redirects

Use `return 200 "ready";` to send a body, `return 404;` to use the generated
error response, or `return 301 https://$host$request_uri;` to redirect.
A URL on its own implies 302. A redirect starting with a slash uses the
request host and listener port. `return 444;` closes the connection and logs
zero response bytes.

The first return in a server runs before location selection. Within a location
it precedes file probes. An internal URI, named or index redirect can select
a location with its own return. A server with an unconditional return can omit
its root. File-serving scopes still require a configured root.

Expressions accept `$host`, `$scheme`, `$request_method`, `$request_uri`,
`$uri` / `$document_uri` and `$args` / `$query_string`. The original request
URI retains its escaping and query through internal redirects. Expansion is
limited to 128 fragments and 64 KiB. Supported numeric statuses are 200–599
excluding nginx internal codes 494–499. The static listener accepts bodyless
requests. Generated HTML identifies Barbican in the footer.

### Custom error pages

Place `error_page` in `http`, `server` or `location`. For example:

```nginx
error_page 404 /404.html;
error_page 500 502 503 504 /50x.html;
error_page 410 =301 https://example.test/archive;
```

A local URI picks a location again, replaces the query with the target's
query, and switches the method to GET except for HEAD. A named target such as
`error_page 405 = @report;` preserves the current URI, method and arguments.
The original client URI remains available through `$request_uri`. Targets
support the same request variables as `return` and an 8 KiB expansion limit.

By default a successful local error document keeps the original status.
`=200` supplies an explicit replacement, and a bare `=` uses the status from
the target handler. External HTTP(S) targets default to 302 and accept the
301, 302, 303, 307 and 308 redirect overrides. An error raised while serving
the target becomes the new status. A `return` with a custom error body sends
that body directly.

A scope inherits its parent's mappings unless it declares an `error_page`
of its own. Within a scope the first mapping for each status wins. Supported
source codes are 300–599 excluding nginx internal codes 494–499. Silent
connection close (444) still takes effect immediately. Request framing and
path validation take place before error-document routing. To allow chained
handlers, use `recursive_error_pages on;`. Internal jumps share the existing
ten-redirect budget. The default is `off`.

### Error logs

`error_log logs/site-error.log warn;` writes warnings and more urgent events
to a regular file. Use `error_log stderr notice;` to send lifecycle notices
and errors to stderr. The packaged systemd configuration uses this form so
the service journal captures those diagnostics.

The default is `logs/error.log` under the prefix at level `error`. Main,
HTTP, server and location scopes accept repeated destinations. The nearest
scope with declarations supplies the whole list. Each destination applies
its own threshold. Supported levels, from most to least urgent, are
`emerg`, `alert`, `crit`, `error`, `warn`, `notice` and `info`. The current
static server rejects debug categories, syslog and memory destinations.

File lookup errors use the location where the lookup failed, including
lookups made while serving a custom error page. A configured `return 404;`
and unsuccessful candidate probes in `try_files` do not create missing-file
diagnostics. At `info`, a peer closing a keep-alive connection uses the last
request's location. Main-context logs include startup, reopen, reload outcome
and graceful shutdown. CLI configuration and compatibility diagnostics keep
their documented stderr behavior.

Barbican writes its own diagnostic wording, timestamp, severity and PID.
Request diagnostics escape untrusted path bytes and omit the original query
and request headers. Strict serving configuration checks open every declared
file. Relative paths resolve under `-p`. The parent directory must exist and
be writable by the service account. Error and access destinations share
regular-file checks and the `-s reopen` rotation mechanism.

## Standalone binary replacement

For an unprivileged foreground CLI process, install the new executable by
atomically renaming it over the original executable path. Keep the configured
PID path and retained listener backlogs the same during replacement. Apply
backlog changes with `-s reload` first. Send SIGUSR2 to the running PID. The
original process moves its locked PID record to the same path with `.oldbin`
appended. The successor loads the configuration, receives the listening sockets
and publishes its PID at the primary path. Both processes can accept connections.

Wait for the original process's notice-level `successor ready` log entry and
verify the new configuration over HTTP. Send SIGQUIT directly to the PID in
`.oldbin` to drain the original generation. The CLI's `-s quit` targets the
primary PID, which now belongs to the successor. To roll back while the
original is running, quit the successor and wait for the primary PID to revert.
A failed exec, failed configuration or five-second handoff timeout leaves the
original generation serving. A subsequent SIGUSR2 can retry the upgrade.

On Linux, a server initially started as root passes its low listening sockets
to an unprivileged successor. The successor checks the configured service
account against its inherited UID and GID, verifies its capability sets and
no_new_privs, and disables process dumps before loading the configuration.
Changing or removing that account requires a restart.

With systemd supervision, the original daemon remains MainPID while both
generations serve. This keeps an unsuccessful replacement within the original
service instance. Quit the old PID to commit the handoff. The original process
asks systemd to adopt its ready successor and synchronizes notifications before
exiting. Subsequent `systemctl reload` and `systemctl stop` target the successor.
The socket unit's listener must remain in the successor configuration. PID and
log destinations must be distinct, including `.oldbin`.

## Literal HTTP reverse proxy

A location may forward to a numeric HTTP endpoint or a literal Unix socket.
For example, `proxy_pass http://unix:/run/app/http.sock;` preserves the
request target and uses `localhost` as the default upstream Host. In a prefix
location, `proxy_pass http://unix:/run/app/http.sock:/api/;` replaces the
matched path prefix with `/api/`. A WebSocket upgrade uses the same socket.
[Unix HTTP and WebSocket comparison](../tests/admin/http_sites.py)

The server still needs
an explicit root for its static fallback. For example, with the gallery
configuration and a local application on port 9000, add this to its server
block. A request to `/api/items?limit=2` reaches the application as
`/v1/items?limit=2`.

```nginx
location /api/ {
    proxy_pass http://127.0.0.1:9000/v1/;
}
```

Omit the URI after the authority to forward the original request target on
a direct request. A literal replacement path is supported in prefix and
exact locations. Upstream requests default to HTTP/1.0. Set `proxy_http_version 1.1;` in
http, server or location to change the request line. A nearer declaration
overrides the inherited version. Both versions use Connection: close by default.
Client keep-alive is independent. The transport accepts fixed-length request bodies up to 1 MiB. Larger requests
receive 413. Origin responses can stream across multiple buffers. A refused
connection without a successful retry produces 502. A timeout before complete response headers produces 504 when
the retry policy permits no further attempt. Proxy exchanges
always contact the origin separately for each client request.

The first implementation accepts fixed-length request bodies. DNS names,
TLS origins and streaming request bodies are pending.

### Proxy a PHP site on two ports

This example assumes an HTTP server is already serving the PHP application at
`127.0.0.1:19000`. Create `empty/` and `logs/` under the Barbican prefix.
Keep PHP source in the application's directory, outside the static root.

```nginx
events {}
http {
    server {
        listen 127.0.0.1:18080;
        listen 127.0.0.1:18081;
        root empty;
        location / {
            proxy_pass http://127.0.0.1:19000;
        }
    }
}
```

In the macOS check, nginx at the HTTP origin forwarded requests to PHP-FPM
over a private Unix socket. A script returned its PHP SAPI, request method,
query parameter and request body. GET and POST returned the expected values
and HTTP 200 on both frontend ports. The check used temporary, available ports.

Point `proxy_pass` at the HTTP origin. PHP-FPM itself speaks FastCGI on its
socket or TCP port. For a direct connection use the PHP-FPM configuration below.
Put `try_files` in a separate location that falls back to the proxy.
Origin Location and Refresh fields use nginx's default prefix rewrite. A local
replacement in Location uses the public host and listening port. Refresh
retains a relative replacement and its original delay. Use `proxy_redirect off;`
to preserve the origin field, or `proxy_redirect OLD NEW;` for ordered literal
rules. The first matching prefix wins. Explicit `proxy_redirect default;` must
follow the location's `proxy_pass`. Regex and variable forms remain pending.

Use `proxy_hide_header` to remove an end-to-end response field, and
`proxy_pass_header` to expose one, including an upstream Server or Date.
Declarations can repeat at http, server and location scope. Hide and pass
lists inherit independently. A local list replaces its parent and a pass
entry wins if both effective lists contain a name. Hiding Set-Cookie removes
every occurrence. Transport framing and X-Accel-Redirect are reserved.

Use `proxy_set_header NAME VALUE;` to generate request fields for the origin.
A scope inherits its parent's entire set until it declares its own first
override. Empty values suppress a field, including a missing client variable.
Repeated declarations with the same name send repeated values. For example:

```nginx
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
```

Whole-field values also support `$http_field_name`, `$remote_addr` and
`$proxy_host`. Literal templates can combine `$scheme`, `$host`,
`$request_uri`, `$request_method`, `$uri` and `$args`. The expanded
overrides have an 8 KiB aggregate budget. The transport controls framing.

Origin responses normally pass through with their status and body. Setting
`proxy_intercept_errors on;` lets a matching `error_page` render a local
document or route to a named location. Unmapped origin errors still pass
through. Gateway failures raised by Barbican use the effective error pages
even with interception disabled. URI redirects convert POST to GET and preserve
HEAD. Named handlers retain the method. The internal redirect limit applies
across the entire exchange.

### Named HTTP upstreams

Define a group in `http` and use its name wherever a proxy location would
otherwise specify a numeric origin. For example:

```nginx
upstream app {
    server 127.0.0.1:9001 weight=3;
    server 127.0.0.1:9002;
    server 127.0.0.1:9003 backup;
}
```

With `proxy_pass http://app;` the origin Host defaults to `app`. Locations
using a group share its smooth weighted round-robin state within the serving
generation. A peer marked `down` receives no traffic. If connecting to a
primary fails, Barbican tries the remaining eligible primaries before trying
standbys. A refusal occurs before any request bytes reach the peer. The
group supports up to 64 numeric TCP peers and weights from 1 to 65535.

Put `least_conn;` inside an upstream to minimize active connections relative
to each peer's weight. Equal loads use weighted round robin. An optional
`max_conns=N` on a server caps its concurrent origin exchanges under either
algorithm. Zero (the default) is unlimited. At capacity, requests may use
backup peers. When the entire group is occupied, the request receives 502.

Use `ip_hash;` in an upstream for client address affinity. IPv4 uses the first
three address octets and IPv6 uses the full address. Selection uses the TCP
peer address and the configured server weights. A full, disabled or failed
peer triggers another selection. Backup entries require round robin or
least connections.

Use `hash KEY;` to assign a request key to a weighted origin. Add
`consistent` to use a ketama ring that limits redistribution when peers
change. Keys can combine literal bytes with HTTP map results and request variables, for example
`hash "$http_x_class:$host/$arg_tenant" consistent;`. A missing variable
expands to empty. An empty key selects by weighted round robin. Each ring
uses 160 points per unit of weight, with a combined configuration limit of
4096 weight units across consistent groups. Point placement uses the exact
configured server address and port.

Use `max_fails=N` and `fail_timeout=T` on an upstream server to control
when a failed peer can receive traffic again. Defaults are one failure and
ten seconds. A refused connection counts as a failure. Once the threshold
is reached, requests use other eligible peers until the interval expires.
A successful probe restores the peer. Use `max_fails=0` to disable failure
accounting. A group containing just one server always tries that server.
Specify the timeout in whole seconds or descending time units such as `1m30s`.

`proxy_next_upstream_tries N;` limits the total number of attempts for one
request, counting the first primary and any backups. A value of one allows
only the initial attempt. Zero (the default) permits all eligible peers.
Set the limit in `http`, `server` or `location`. The nearest setting wins.

`proxy_next_upstream` selects conditions for another attempt. The default is
`error timeout`. Other supported conditions are `invalid_header`,
`http_403`, `http_404`, `http_429`, `http_500`, `http_502`, `http_503` and
`http_504`. A status is evaluated as soon as the origin sends the response
headers. A final origin response retains its body. A retried 403 or 404
leaves the peer eligible for subsequent requests. Other retried statuses
count toward its failure threshold.

A POST, LOCK or PATCH that has already been sent requires `non_idempotent`
as well as the matching retry condition. A refused TCP connection occurs
before sending the request. Repeated declarations at one scope combine.
A declaration at a nearer scope replaces inherited conditions. `off`
disables retries even when combined with other options. The cache-specific
`updating` value is unsupported.

`proxy_next_upstream_timeout T;` limits the elapsed time in which another
origin attempt may begin. The window starts with the first attempt and
applies across primary and backup peers. A response from an origin already
contacted can finish after the window expires. A value of zero (the default)
disables this retry limit. A bare integer denotes seconds, and units such as
`250ms` and `1s500ms` are supported. HTTP, server and location settings inherit.

### Persistent HTTP connections to an origin

Use `keepalive` inside a named upstream and enable persistent HTTP at the
origin-facing location. For example:

```nginx
upstream app {
    least_conn;
    server 127.0.0.1:9001;
    server 127.0.0.1:9002;
    keepalive 16;
    keepalive_requests 1000;
    keepalive_timeout 60s;
    keepalive_time 1h;
}
```

With `proxy_pass http://app;`, set `proxy_http_version 1.1;` and
`proxy_set_header Connection "";`. The group can keep up to 16 idle sockets
across its peer addresses in this example. When the list fills, the least
recently used idle socket closes. Active exchanges can exceed the idle capacity.
Locations using the same group share its sockets within the serving generation.
Declare the balancing method before `keepalive`.

The last three directives show the defaults. The request limit closes a
socket after serving that many requests. The idle timeout closes an unused
socket even when no new request arrives. The age limit is checked when
returning the socket after an exchange. These settings apply to connections
from Barbican to the origin.

### Origin read intervals

Set `proxy_read_timeout` in `http`, `server` or `location`. The nearest
declaration applies, including on a reused connection. The default is 60
seconds. After flushing the request, the proxy waits up to this interval for
the complete response headers. A header timeout can retry a different origin.
During the body, completed socket reads extend the timer. Like nginx 1.28.0,
Barbican keeps an existing timer if the new deadline differs by less than
300 ms. A timeout after headers preserves the origin status, closes the client
connection with incomplete framing and skips further origin attempts. The
current transport holds the complete bounded body until it can deliver it.

Use `proxy_connect_timeout` to set the deadline for establishing a new
origin socket. The default is 60 seconds. A timeout uses the `timeout`
condition in `proxy_next_upstream`. A prompt refusal uses `error`. A cached
socket needs no new TCP handshake. A nearer server or location setting
overrides the HTTP-level value.

Use `proxy_send_timeout` to set the interval between writes of a buffered
request to the origin. The default is 60 seconds. HTTP, server and location
settings inherit. Once the request has flushed, the read timeout controls
the wait for response headers. A write timeout marks the attempt as sent.
Replaying a partially sent POST, LOCK or PATCH therefore requires the
`non_idempotent` condition as well as `timeout`.


### Proxy response buffering

Set `proxy_buffering on;` (the default) or `proxy_buffering off;` in an
http, server or location block. The closest setting applies. The origin may
override it for the current response with `X-Accel-Buffering: yes` or `no`.
The proxy hides that field from clients by default.

Buffered delivery starts with a page of origin data or the end of the body.
Unbuffered delivery forwards available frames. Both modes support responses
larger than the request-body limit and apply backpressure when the client
stops reading. Set `proxy_buffers number size;` to control read-ahead after
the first page. The default is eight page-sized buffers. A nearer declaration
replaces both values. Sizes use bytes or a case-insensitive K or M suffix.
The default busy-buffer allowance is twice the larger of the page and buffer
size. The configured buffers must hold that allowance plus one spare buffer.

When all configured memory buffers are occupied and the downstream socket
blocks, Barbican can continue reading the origin into one temporary file.
`proxy_max_temp_file_size` defaults to 1 GiB per response. Zero selects
memory-only delivery. A positive limit must be at least the larger of the
page and proxy buffer sizes. Once the file reaches the limit, the origin
waits for memory space. Unbuffered transfers read on downstream demand.

`proxy_temp_path scratch 1 2;` places temporary files under `scratch`
relative to the prefix. Absolute paths are also supported. The optional
levels take digits from the end of the numeric filename, with up to three
levels and ten digits in total. The default directory is `proxy_temp` under
the prefix. Locations inherit both the path and the file limit.

Barbican opens the temporary directory when preparing a serving generation.
The parent must exist and allow the service account to create the directory,
or the administrator can supply the directory in advance. Use a directory
whose owner controls write access. Files are created with mode 0600 and
unlinked while open. The first spill produces a warning in the location's
error log if its threshold includes warnings. Explicit
`proxy_temp_file_write_size` is outside the current supported scope.

### WebSocket reverse proxy

A location can switch an HTTP/1.1 GET to WebSocket on its selected origin.

```nginx
location /chat/ {
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection upgrade;
}
```

The client must request the upgrade and the origin must accept it with a
matching 101. The endpoints negotiate the WebSocket key, extensions and
subprotocol. Origin HTTP error responses follow the ordinary proxy path.
A switched socket occupies its selected peer's connection slot until the
tunnel closes. An origin read uses `proxy_read_timeout`, a blocked write
to the origin uses `proxy_send_timeout`, and the ordinary frontend write
deadline applies to a blocked client. A graceful quit drains active tunnels.
The combined log records 101 and the bytes relayed to the client after the
upgrade.

### HTTP maps for upstream headers

Declare a map in the HTTP block. Use its variable as the value of a
`proxy_set_header` in the proxy location. For example, the following map
selects `close` for a missing Upgrade field and `upgrade` when it is present.

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
```

Use `proxy_set_header Connection $connection_upgrade;` alongside
`proxy_set_header Upgrade $http_upgrade;`. A mapped Connection value must be
empty, `close` or `upgrade`. Other expansions produce a 400 before forwarding.

Sources and results can combine literals, proxy request variables and other
maps. Lookup first checks exact keys without regard to ASCII case.
With an initial `hostnames;` line, leading wildcard masks precede trailing
wildcard masks, and the longest mask within each group wins. Next come
`~` and `~*` expressions in file order, then `default` or an empty result.
Regex results can use their own named and numbered captures. An empty
header result suppresses the field. Included files use the same row syntax.

Map evaluation is lazy and cached for the request, including rewrites and upstream header construction.
The supported limits are 64 map and geo variables combined, 32 regexes per map, 16 nested evaluations
and 8 KiB per expanded source. The upstream header budget also applies.
Use `volatile;` inside a map to recalculate its value when read again. A
nonvolatile map that reads a volatile map retains its own first result. Each
rewrite expression or set of upstream options permits 8192 variable lookups.
Captures exported to other directives remain pending.

### Trusted forwarding headers

Use `set_real_ip_from` for the numeric addresses or CIDRs of your forwarding
proxies. The default list is empty. A local list replaces its parent in
HTTP, server and location scopes. Choose the address header with
`real_ip_header` (default `X-Real-IP`).

```nginx
set_real_ip_from 127.0.0.1;
real_ip_header X-Forwarded-For;
real_ip_recursive on;
```

With a trusted transport peer, recursive lookup walks the list from right to
left until it reaches the first untrusted address. With recursion off, it
uses the rightmost address. A repeated X-Forwarded-For field continues the
chain. Server policy runs after reading the request, then the selected
location may establish the client if the server did not. The effective
address supplies combined logs, upstream placement and `$remote_addr`.
Use `$realip_remote_addr` in an upstream header to retain the transport
peer. Each keep-alive request starts with its own transport identity.
Numeric header values may include a port. Forwarded HTTP client port variables and hostname-based trust declarations
remain pending.

### Load balancers using PROXY protocol

Add `proxy_protocol` to an HTTP listen address to require one connection
preamble. Every virtual server on that socket uses the same wire format.
Ordinary HTTP requires a separate listen address. To adopt the advertised
client IP, configure `set_real_ip_from` for the load balancer and use
`real_ip_header proxy_protocol;` in the desired scope.

Barbican reads text TCP4/TCP6 and binary v2 STREAM IPv4/IPv6 endpoints.
UNKNOWN and LOCAL continue without endpoint metadata. A complete preamble
must fit in the initial read, capped at 4096 bytes. Extra binary TLVs are
consumed as part of the preamble. TLV variables remain pending.

Upstream request headers can use `$proxy_protocol_addr`, `$proxy_protocol_port`,
`$proxy_protocol_server_addr` and `$proxy_protocol_server_port`. These
variables report the load balancer's claims regardless of trust. The effective
client address changes only after the configured transport trust check.

### CIDR geo variables

Use `geo $class { ... }` to classify the effective client IP, or
`geo $source $class { ... }` to classify another variable. The longest
matching network wins. Results are literal bytes. A missing default
expands to an empty value. Invalid or absent source addresses look up
255.255.255.255. IPv4-mapped IPv6 addresses use the IPv4 table.

```nginx
geo $network_class {
    default external;
    127.0.0.0/8 local;
    ::1 local;
}
```

Include CIDR rows from another file with `include`. Use `delete NETWORK;`
to remove a previously defined prefix. Map expressions, proxy request
headers and upstream hash keys can use geo results. Address ranges and
the geo-specific forwarding directives require separate support.

### Conditional returns

A server or location may declare `if` blocks containing a single `return`.
The first matching return ends the rewrite phase. A URI internal redirect
runs the server conditions again. A named location starts with its own rules.

```nginx
if ($host = cert.example.test) {
    return 301 https://$host$request_uri;
}
```

Use a request variable alone to test its value. An empty value or the single
byte `0` is false. Use `=` and `!=` for bytewise comparisons. Both operands
support the request variables available to static returns, including
`$host`, `$uri`, `$args`, `$request_uri`, `$scheme` and `$request_method`.
The left operand is a single variable. The right operand may also contain literal bytes. Conditions and returns can
read assigned variables, HTTP headers, query arguments and maps.

Use `~` or `!~` for a literal, case-sensitive PCRE2 pattern, and `~*` or
`!~*` for its case-insensitive form. Use noncapturing groups. The routing
pattern size, match, depth and heap limits also apply to conditional returns.
For example, `if ($request_method !~ ^(?:GET|HEAD)$) { return 405; }`
admits GET and HEAD to subsequent processing.

### Request-local set assignments

Server and location rewrite steps execute in file order. Use `set $name VALUE;`
to save the expanded bytes for subsequent conditions, returns and proxy
request headers. References to a declared variable before assignment expand
to empty. A later assignment can use the variable's previous value.
The scope can contain up to 128 assignments and conditions before its
unconditional return. A configuration can declare 64 distinct assigned names.
Each assigned value is bounded to 8 KiB and their combined size to 64 KiB.

A URI internal redirect re-runs server assignments for the new path. A named
location keeps the existing assignments and starts its own steps. A map
already read by the request retains its selected value across assignments.

### URI rewrites

Declare `rewrite REGEX REPLACEMENT [FLAG];` in a server or location. The
regex matches the current normalized path. The replacement accepts
numbered captures from `$1` through `$9` and supported request variables.
Use a path beginning with `/` for an internal rewrite.

```nginx
rewrite ^/articles/([0-9]+)$ /archive/$1?source=article last;
```

With no flag the next rewrite step sees the changed URI. When the scope
finishes, the server selects a location for the changed URI. `last` selects
a location immediately. `break` continues with the existing location's
content handler. At a proxy location with `break`, the complete rewritten
URI goes to the origin. New arguments precede the previous arguments. A
trailing `?` on the replacement discards the previous arguments.

Use `redirect` for 302 and `permanent` for 301. A replacement starting
with `http://`, `https://` or `$scheme://` defaults to 302. Internal rewrites
share the existing bounded redirection loop. `$request_uri` keeps the
original request target throughout.

## Serve PHP directly with PHP-FPM

From the repository root, build Barbican and start the example pool as your
regular user. The pool listens on `127.0.0.1:19083`. On Homebrew, use
`"$(brew --prefix php)/sbin/php-fpm"` if `php-fpm` is outside your PATH.

```sh
cargo build --locked --release -p barbican-cli
php-fpm -F -y "$PWD/examples/php-fpm/pool.conf"
```

Start the frontend in a second terminal from the repository root.

```sh
./target/release/barbican -p "$PWD/examples/php-fpm" -c barbican.conf
```

Open `http://127.0.0.1:18083/?name=Victor` or send a POST. The PHP script
returns JSON with the FPM runtime, the request method and the body length.
Stop each foreground process with Ctrl-C. [Example files](../examples/php-fpm/)

```sh
curl --data 'abcd' 'http://127.0.0.1:18083/?name=Victor'
```

To use an existing Debian pool, point the location at its actual socket.
The following form uses the Debian nginx include files in the configuration
directory. Set the server's `root` to an absolute path visible to both processes.

```nginx
index index.php;
location / {
    try_files $uri $uri/ /index.php?$query_string;
}
location ~ \.php(/|$) {
    include snippets/fastcgi-php.conf;
    fastcgi_pass unix:/run/php/php-fpm.sock;
}
```

The standard Debian split and saved `$fastcgi_path_info` support paths such
as `/index.php/detail/42`. The PHP location also accepts a literal
`fastcgi_index index.php`. Supply `SCRIPT_FILENAME` through `fastcgi.conf` or
define it explicitly when including `fastcgi_params`. A location that sets
its own parameters replaces its parent's parameter table. The usual
`fastcgi_param HTTPS $https if_not_empty` reports TLS to PHP.

The current handler buffers at most 1 MiB of request body and 1 MiB of response
body. One exchange has a 15-second deadline. Pool connection or response errors
produce 502, and deadline expiry produces 504. Streaming, custom
FastCGI timeout directives and arbitrary path-info split expressions are pending.

To reuse backend connections, define a named upstream in `http` and reference
it in the PHP location. Each group accepts one absolute Unix socket or numeric
loopback TCP endpoint.

```nginx
upstream php {
    server unix:/run/php/php-fpm.sock;
    keepalive 4;
    keepalive_timeout 100ms;
    keepalive_requests 1000;
}

server {
    listen 127.0.0.1:8080;
    root /srv/app/public;
    location ~ \.php$ {
        include fastcgi.conf;
        fastcgi_pass php;
        fastcgi_keep_conn on;
    }
}
```

`fastcgi_keep_conn` defaults to `off` and inherits through `http`, `server` and
`location`. An idle socket can serve a location with the flag off, then closes
after that exchange. Literal destinations always open a fresh connection.
`keepalive` limits idle sockets across the whole Barbican generation. The sum
of FastCGI cache sizes may be at most 32. Each idle socket can occupy a PHP-FPM
child. Leave children available for other users of the pool. nginx applies each
upstream cache size per worker. `keepalive_time` limits connection lifetime at
the end of an exchange.

On macOS, starting Barbican with a PHP-FPM location selects up to four network
threads according to available CPU capacity and four filesystem workers.
`TOKIO_WORKER_THREADS` overrides the network thread count. Worker sizing is
selected at process start. A configuration reload can add a PHP location to
an existing process, and a process restart applies the new sizing.

PHP loads its own extensions when PHP-FPM starts, including shared extensions
configured through `extension` or `zend_extension` in the FPM PHP configuration.
To inspect that configuration, run the pool's `php-fpm -i` and look for the
loaded configuration file and additional INI scan directory. Reload PHP-FPM
after changing extensions. [PHP configuration files](https://www.php.net/manual/en/configuration.file.php)

## Local uwsgi and SCGI applications

Choose the directive matching the protocol spoken by the application socket.
The following locations can share a server with an explicit document root.
Put the nginx parameter includes next to the main configuration.

```nginx
location /app/ {
    include uwsgi_params;
    uwsgi_pass unix:/run/myapp/uwsgi.sock;
}
location /service/ {
    include scgi_params;
    scgi_pass 127.0.0.1:9900;
}
```

Each request opens one local connection. The uwsgi client sends a standard WSGI
request with both modifiers zero. SCGI sends the actual body length first and
sets SCGI to 1. Both use a 15-second deadline, at most 65,535 bytes of encoded
parameters, 8 KiB of response headers and a 1 MiB body in each direction.
Valid CGI headers and HTTP/1.x status lines are accepted. Duplicate cookies,
status, binary bodies and HEAD lengths passed the nginx differential. The
Python HTTP site template is for an application listening in HTTP mode.
[Application gateway comparison](../tests/compat/application_gateways.py)

## Precompressed static files and cache expiry

`gzip_static on` checks for a regular `.gz` sibling beneath the selected
root or alias. Requests eligible for gzip receive the compressed file with
the public URI's content type. Range and validators apply to the selected
bytes. `gzip_static always` serves the compressed sibling independently of
the client's encoding preferences. `gzip_vary on` adds `Vary: Accept-Encoding`
for a negotiable representation. These directives inherit across HTTP, server
and location scopes. They read previously compressed files.

`expires 7d` sets Expires and Cache-Control on eligible response statuses.
Negative intervals set no-cache. A location can override an inherited expiry
with `off`, `epoch` or `max`. The current parser accepts literal access-time
intervals. [Differential test](../tests/admin/static_site.py)

### Allow or deny HTTP clients by address

Use `allow` and `deny` in HTTP, server or location scope. Each rule accepts
one IPv4 or IPv6 address, a CIDR prefix or `all`. Rules run in declaration order.
The first match decides, and an unmatched client can proceed. Any rules in a
child scope replace the entire inherited list.

```nginx
location /internal/ {
    allow 192.0.2.0/24;
    allow 2001:db8:23::/48;
    deny all;
}
```

The check uses the effective client address after trusted real-IP processing.
A matching denial returns 403 before content lookup. A rewrite-phase `return`
finishes earlier, as it does in nginx. This implementation covers TCP HTTP
listeners. [Differential test](../tests/compat/http_access.py)

### Omit the server version

Use `server_tokens off;` in an `http`, `server` or `location` block.
Barbican sends its product name in the built-in Server field and generated
page footer. This matches the version suppression of nginx with the same
setting. Barbican also omits its version by default. Strict validation
rejects `on`, `build` and duplicate declarations in the same scope.
[HTTP differential](../tests/compat/security_headers.py)

### Add security response headers

Use `add_header NAME VALUE [always];` with literal security fields in HTTP,
server or location scope. Supported names include HSTS, CSP and CSP Report-Only,
X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy,
Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy,
Cross-Origin-Resource-Policy and Reporting-Endpoints. Each scope admits up to
64 declarations and 32 KiB of field names and values. Any local declaration
replaces the inherited list. An empty value suppresses its field.

```nginx
add_header X-Content-Type-Options nosniff always;
add_header Referrer-Policy strict-origin-when-cross-origin always;
```

The standard eligible response codes are 200, 201, 204, 206, 301, 302, 303,
304, 307 and 308. Use `always` to include errors. An internal error-page
redirect selects its final location's header policy. Repeated CSP declarations
remain separate fields. [Header differential](../tests/compat/security_headers.py)


### Filter PHP-FPM response headers

Use `fastcgi_hide_header X-Powered-By;` to suppress the PHP signature at the
web server. Each declaration takes one literal application field beginning
with `X-`, or `Set-Cookie`. Field names are case-insensitive. A declaration
removes all values for that name. Hiding `Set-Cookie` may disable application
sessions. An HTTP-level list applies to its servers and locations until they
declare a list of their own. Keep framing fields and `X-Accel-` controls out
of these lists. [nginx comparison](../tests/compat/php_fpm.py)

## Concurrent requests per client

Declare a named connection zone in `http`. Set limits at the HTTP, server
or location level. A child scope inherits the entire list unless it declares
its own. Each zone can appear once per list. Admission requires a free slot
in every listed zone. A refusal releases any slots taken for that attempt.

```nginx
http {
    limit_conn_zone $binary_remote_addr zone=downloads:1m;
    server {
        listen 8080;
        root /srv/www;
        location /downloads/ {
            limit_conn downloads 4;
        }
    }
}
```

Barbican admits up to four concurrent requests in this location per effective
client IP. The next receives 503. Each HTTP/2 stream counts separately. An
idle HTTP/1 keep-alive connection uses no slot. Trusted real-IP selection
precedes counting. Rewrites that return immediately run before admission.
Admission runs after the complete request headers and before reading a gateway
upload. An admitted request keeps its slots while the body arrives, while the
origin runs and during frontend response delivery, including a flow-controlled
download.

The supported key is `$binary_remote_addr`, with a count between 1 and 65535.
Zones share a 64 MiB total budget with request-rate zones. The active-address
table budgets 128 bytes per client. A full table refuses a new address until a
slot becomes available. The process shares counters among listeners and across
reloads with the same zone name and size. Process replacement starts fresh.
When a reset and new HTTP/2 request arrive together, cancellation and admission
can race. The comparison synchronizes cancellation with an HTTP/2 PING.
[nginx semantics](https://nginx.org/en/docs/http/ngx_http_limit_conn_module.html) · [Differential test](../tests/compat/http_connection_limits.py)

## HTTP Basic authentication

To protect a site or location with a literal realm, keep the htpasswd file
outside every document root and alias. A relative password path resolves
from the directory of the main `-c` file, including inside nested includes. Give the service read
access. For example, create a new password file with
`htpasswd -cB -C 10 /etc/barbican/users.htpasswd reader`. Omit `-c` when
updating an existing file. Use HTTPS when sending Basic credentials.

```nginx
auth_basic "Members";
auth_basic_user_file /etc/barbican/users.htpasswd;
location /public/ { auth_basic off; }
```

The two directives inherit independently at HTTP, server and location scope.
Rewrite-phase returns run first. Address denial takes precedence over a password
challenge. An internal redirect checks its selected location. Each request
checks the current file, so an atomic password-file replacement takes effect
without a reload. The file may contain comments, optional comment columns and
LF or CRLF line endings.

Barbican supports bcrypt prefixes `$2a$`, `$2b$` and `$2y$` with cost 4–14.
It rejects passwords longer than 72 bytes. Variable realms and variable password paths fail configuration validation. Credential checks
require a regular file of at most 1 MiB and reject a final symlink. An unknown
user or incorrect password receives a 401 with the selected realm. A matching
entry with an unsupported hash returns 500. A missing file with credentials
presented returns 403. Configuration testing validates the directives;
file contents are checked when the request uses them.

## Relay TCP and UDP on local ports

Put `stream` beside `http` in the main configuration. This example relays TLS connections from port 18443 without terminating TLS. A ClientHello for `app.example.test` goes to port 19443. Unknown or absent SNI goes to 19444. UDP clients on 15353 send datagrams to the local DNS backend on 15354.

```nginx
events {}
stream {
    map $ssl_preread_server_name $origin {
        app.example.test app;
        default fallback;
    }
    upstream app { server 127.0.0.1:19443; }
    upstream fallback { server 127.0.0.1:19444; }

    server {
        listen 127.0.0.1:18443;
        ssl_preread on;
        proxy_connect_timeout 2s;
        proxy_timeout 1m;
        proxy_pass $origin;
    }
    server {
        listen 127.0.0.1:15353 udp;
        proxy_timeout 5s;
        proxy_pass 127.0.0.1:15354;
    }
}
```

The TLS backends provide their own certificates. Each UDP client retains its upstream socket until the idle timeout. Stream currently supports numeric loopback endpoints and requires a daemon with the optional serving sandbox off. The strict configuration check reports incompatible deployments. [Transport verification](roadmap.md#phase-7-transport-verification)
