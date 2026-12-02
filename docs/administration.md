# Administration contract (v1.0 target)

The read-only `barbican history [--json] [--state-dir DIRECTORY]` command lists
the public identifier, version and durable status of each transaction in identifier
order. It defaults to `/var/lib/barbican` and leaves an absent store untouched.
Invalid entries, unknown manifest versions and unsafe file modes fail the whole
listing. The modifying commands below describe the v1.0 target.

`barbican cert list [-p PREFIX] [-c FILE] [--json]` enumerates unique public certificate paths from the compiled configuration. `cert show NAME` returns the configured chains whose leaf covers the DNS name or IP. The offline output includes SHA-256 fingerprints, certificate validity, SANs, advertised OCSP responder URIs and the local 30-day renewal threshold. The local threshold remains available for every inspected chain. For managed certificates, list and show also read the saved renewal time when its fingerprint matches the current leaf. Use `--state-dir DIR` to locate a custom scheduler cache. JSON identifies the source as `scheduler_cache`, `expiry_threshold` or `revoked`. Inventory reads never create state or contact an authority.

`barbican control status|reload [--socket PATH] [--json]` contacts the running daemon. The packaged service publishes `/run/barbican/control.sock`. Standalone instances can set `BARBICAN_CONTROL_SOCKET` to an absolute path under a directory they own. A success reply contains the serving PID, instance and generation. A rejected reload exits nonzero and returns the generation that retained traffic. [Protocol decision](adr/023-local-administration-control.md)

## Shared mutation guarantees

All modifying commands support --dry-run (unified diff, no side effects), are
idempotent, save snapshots under /var/lib/barbican/history/, and follow atomic
write → barbican -t → reload → local HTTP/HTTPS health check. Failure rolls back
the previous state and reloads it. `history` lists snapshots; `rollback <id>`
restores one through the same checks. Persistent formats require approval before
implementation; multi-file crash recovery must be designed explicitly.

Additions to existing files use `# barbican:begin <feature> v<N>` and
`# barbican:end <feature>`. Bytes outside markers are never changed without
--force. All commands offer readable output and --json, with documented exit
codes. A Unix control socket at /run/barbican/control.sock allows only root and
the barbican group; operations needing a reply do not rely on signals alone.

## Phase 4 storage and control review

The owner approved the two independently versioned records on 2026-12-01.
[ADR 022](adr/022-persistent-administration-formats.md) records the decision.

| Record | Approved representation | Recovery or operational use |
| --- | --- | --- |
| Configuration transaction | One private directory under `/var/lib/barbican/history/<id>/`, with a versioned JSON manifest and exact file bytes stored separately | Reconstruct the prior bytes, file type, link target, ownership and mode, including a previously absent path |
| ACME account | Versioned JSON metadata scoped to the CA directory and account identifier, with a separate owner-only PKCS#8 key file (0600) | Reopen the same account after restart, keeping staging and production accounts distinct |

The ACME library stores accounts in `acme/<sha256-directory-url>/<account-name>/`.
The v1 `account.json` contains `version`, `directory` and the CA-assigned
`account` URL. The separate `key.pk8` holds DER-encoded PKCS#8. Both files
use mode 0600. The library takes an exclusive account-directory lock, syncs
the key before contacting the CA and atomically publishes confirmed metadata.
An interrupted registration retries with the original key.

The journal stores paths and link targets as JSON byte arrays. The v1 manifest records the configuration root device/inode, each entry’s before/after type, permissions, ownership and SHA-256 for regular files. Each `N.before` or `N.after` snapshot contains only the exact bytes of that file. New manifests are synchronized and published by rename. Verification failures restore the prior version and run verification again; an interrupted prepared transaction blocks new work until recovery. The journal refuses hard-linked files, symbolic-link parent directories, special files, and roots or parent directories writable by other users.

During an explicit rollback the manifest enters `reverting`. A failed check of the old configuration causes the journal to reinstall and verify the last committed files before reporting the failure. If the process exits or the second check fails, the transaction stays pending and blocks further writes. Recovering a `reverting` record restores the committed generation. Recovering a `prepared` record restores the files from before the apply. Both directions require successful verification before clearing the pending state.

The transaction design must preserve non-UTF-8 paths and link targets.
Encode those byte strings losslessly in the manifest. Record the expected
pre- and post-change identity of each managed path. Serialize writers
across the journal, file changes, validation, reload and health check.
Persist the snapshot and intent before replacing the first file. Recovery
must distinguish an interrupted operation from a committed one, restore
the previous files durably and check the reloaded generation. ACME account
metadata references the private key. Store external credential references
separately from history and human-readable diagnostics.

The control socket design should version each request and response, bound
the frame length before allocation, and return a request identifier and
configuration generation with the reload result. Enforce the configured
Unix socket owner and group and verify peer credentials. Keep mutating
commands under the same writer lock. Exercise disconnect, oversized frame,
concurrent mutation and daemon restart during recovery in phase 4.

## Sites (phase 5)

`site new <domain>` supports types static, php, python, proxy, wordpress, laravel
and redirect; --root, --upstream (Unix socket or TCP), --php-fpm, --aliases,
--https auto|off, --secure and --dry-run. Support list, show, enable, disable,
remove and edit. Edit runs $EDITOR, validates and restores on failure.

Versioned templates are embedded in the binary. Generate sites-available files
and sites-enabled links under /etc/barbican, or the selected /etc/nginx layout.
Generated files must pass nginx -t as well as Barbican validation. Automatic
HTTPS is the default: establish HTTP, issue, install TLS/HTTP2 and redirect
HTTP to HTTPS in a single coordinated operation. Check domain resolution (or
warn about a Cloudflare proxy), port availability and root permissions first.

Templates include safe FastCGI/path-info handling, Laravel public/ roots,
WordPress xmlrpc/upload-PHP restrictions and login limits, Python Unix upstreams
with forwarding/WebSocket headers, and static caching/gzip_static.

### Create a PHP site

`barbican site list [-p PREFIX] [--json]` lists canonical DNS-name
`.conf` files in the local sites layout. `site show NAME` reports one entry.
Both commands inspect disk without starting the daemon or creating history.
The output identifies the enable link and the generated site marker. An
unexpected link target fails inspection.

`site enable NAME` and `site disable NAME` toggle the standard enable link
while preserving the available file. `site remove NAME` removes the link and
the managed file. It refuses to delete unmanaged text outside the site block.
Certificate files and profiles have their own lifecycle. These operations
support dry-run, JSON and the same journal rollback as creation. Activation
checks the HTTP route and verifies the configured TLS leaf for each alias on
every explicit TLS listener. A failed check restores the preceding activation.

`site edit NAME` opens the managed block in a private working copy. Set
`EDITOR` to an executable (default `vi`), or to a wrapper script for
additional arguments. Outside bytes and file permissions are preserved.
`--dry-run --json` returns the proposed diff after checking it against the
HTTP configuration, including when the site is disabled. A concurrent file
change cancels the edit. Applying an edit reloads the daemon and probes the
active site. Use the returned transaction ID to restore the previous file.

The HTTP PHP template is available on a running daemon. Its configuration prefix
must contain trusted `sites-available/` and `sites-enabled/` directories and
include `sites-enabled/*.conf` in the `http` block. Supply an existing public root
and a PHP-FPM pool that can read the same files. Set `BARBICAN_CONTROL_SOCKET`
to the daemon socket when using a custom installation.

```sh
barbican site new app.example.test --type php --https off \
  --listen 127.0.0.1:8080 --root /srv/app/public \
  --php-fpm unix:/run/php/php-fpm.sock --aliases www.app.example.test --dry-run
```

For Laravel, use `--type laravel --root /srv/my-project`. The template sets
the document root to `/srv/my-project/public`, forwards application routes
to `index.php` with their query string, and rejects other PHP entry points
and dotfiles. Both PHP templates accept an absolute socket path with or
without the `unix:` prefix. Defaults are `/var/www/DOMAIN` for the project
root and `/run/php/php8.4-fpm.sock` for PHP-FPM.

Omit `--dry-run` to install the site. The preview shows the added lines and
relative enable link. `--json` returns the action, diff and transaction ID.
The command accepts `-p`, `-c`, `--state-dir` and `--socket`. The application must
return 2xx or 3xx to a HEAD request at `/` for each hostname. A failed configuration
or live health check restores the previous generation. Repeating the command
with identical options checks the live site and leaves history unchanged.
Use `barbican rollback ID` to undo a creation. Use `--https off` to create only the plaintext site.
A later `cert issue` on this layout journals the configuration in
`sites-available/` and preserves the same-name relative link in
`sites-enabled/`. Nonstandard link targets fail before requesting issuance.

### Create an HTTPS site

```sh
barbican site new app.example.test --type php --root /srv/app/public \
  --php-fpm /run/php/php-fpm.sock --aliases www.app.example.test --staging
```

All seven types default to automatic HTTPS. Use a running daemon with the
sites layout above. Public HTTP-01 requires port 80 to reach its loopback
listener for every requested name. The CLI checks DNS and local listener
availability; an off-machine address may belong to a front proxy that must
forward the challenge. The final site serves the application on HTTPS,
redirects HTTP to the literal primary name and preserves the original URI.
Use `--ca URL --ca-bundle FILE` for a private authority and `--https-port`
for a custom local TLS port. The account supports an optional `--email`.

`--dry-run` checks the final configuration offline and prints the site and
enable-link diff. It returns `would_configure_https` for a new plan. An applied
creation reports one history ID. Repeat the same command to verify an existing
installation. If the application health check fails, the CLI restores the old
files and reloads. After an interrupted operation, start the daemon if needed,
inspect `barbican history` and run `barbican rollback ID` with the same prefix,
state directory and socket. ACME account registration and publicly recorded
certificate issuance have a separate lifecycle. [History v2](adr/032-staged-site-transactions.md)

### Redirect an existing managed site to HTTPS

After `cert issue`, use `site edit NAME` to move the plaintext listener into a
second server block within the managed site. That block takes exactly the HTTP
listener, the same ordered `server_name` list, and a 301 or 308 return to the
literal primary hostname followed by `$request_uri`. Include the HTTPS port
when it differs from 443. Keep the existing certificate block at the start of
the application server, add `http2 on;` after it, and keep the application
locations there. Here is the plaintext block for a local example.

```nginx
server {
    listen 127.0.0.1:8080;
    server_name app.example.test www.app.example.test;
    return 308 https://app.example.test:8443$request_uri;
}
```

The same IPv4 or IPv6 loopback address must host both listeners. A
managed renewal recognizes this pair without changing the redirect. Editing
and activation check the certificate and application for every alias.
[Seven-template HTTPS test](../tests/acme/site_templates.py)

### Create a WordPress site

Use `site new blog.example.test --type wordpress --https off --root /srv/wordpress
--php-fpm /run/php/php-fpm.sock`. The site serves the existing installation and
sends front-controller requests to `index.php`. It rejects XML-RPC, direct
access to wp-config.php and requests for PHP files in the uploads directory.
Each site declares its own per-client login zone at five requests per minute
with an immediate burst of two extra requests. A rejected login returns 503.
The zone survives a configuration reload with the same name and size.
[WordPress integration](../tests/admin/wordpress_site.py)

### Create a static site

Use `site new assets.example.test --type static --https off --root /srv/assets`
with an existing root and a working index. The generated configuration serves
`index.html`, denies hidden paths outside `.well-known`, and sets a seven-day
expiry on common stylesheet, script, image and font extensions. Publish a
regular `.gz` sibling alongside a file to enable negotiated compression. The
template sets `gzip_vary on` so shared caches can distinguish representations.
[Comparison against nginx](../tests/admin/static_site.py)

### Create a proxy or redirect site

Use `site new api.example.test --type proxy --upstream 127.0.0.1:8000
--root /srv/api/public --https off` for a fixed numeric HTTP origin. Supply
an existing root for the server configuration. The proxy preserves the request
target and body and sets Host, X-Forwarded-For and X-Forwarded-Proto.

Use `site new app.example.test --type python --https off --root /srv/app/public
--upstream /run/myapp/http.sock` for a Python HTTP application with WebSocket
upgrades. Start the application first so the post-reload probe can reach it.
Both Python and proxy sites accept a Unix socket path or numeric TCP endpoint.
The Python template adds the HTTP Upgrade and Connection headers for WebSocket.

Use `site new old.example.test --type redirect --upstream https://new.example.test
--https off` for a permanent 308 redirect that retains the original path and
query. A literal DNS origin may include a nonzero port. Both site types accept
the same listener, preview, history and JSON options as the PHP template.
[nginx differential](../tests/admin/http_sites.py)

## Certificates and ACME (phase 4)

The shared ACME v2 client implements RFC 8555, HTTP-01, TLS-ALPN-01 and Cloudflare
DNS-01; wildcards require DNS-01. Support EAB when required by the CA, configurable
directory URLs (including Let's Encrypt, ZeroSSL and Google Trust Services),
ARI (RFC 9773), ECDSA P-256 by default and optional RSA 2048/3072.

`cert issue <domain>...` supports --challenge http|tls-alpn|dns, --dns-provider,
--dns-credentials, --key, --email, --ca, --staging, --deploy-hook and --dry-run.
Also implement list, show, renew (--all or domain, --force), revoke (--reason),
and import --from-certbot [path]. Show chain, SANs, OCSP, fingerprints, expiry,
remaining days and planned renewal as appropriate.

The ACME library can publish HTTP-01 through the running daemon’s authenticated control socket. Configure a matching `server_name` on a plaintext listener. An exact Host and GET path serve the proof while its client connection is open, up to five minutes. Closing the connection releases the proof. Other hosts and paths continue through normal routing. Reload rechecks the configured names and retains eligible active proofs. The daemon accepts up to 100 simultaneous proofs and reserves separate capacity for control commands. For a first issuance with the daemon stopped, the CLI locks the inactive PID file, validates the plaintext site, and runs an HTTP-01 listener on port 80 for the order. The transaction verifies its new configuration through a short-lived serving process on the configured loopback addresses. An activation failure restores and rechecks the previous site. The service stays stopped until the operator starts it. An occupied port 80 is reported as an error.
Renew in process only with barbican_acme on; otherwise install a twice-daily
systemd barbican-renew.timer with randomized delay. Renew with 30 days remaining
or as ARI directs. Store state in /var/lib/barbican/acme (0700), DNS credentials
in a 0600 file, and verify least privilege for the selected Cloudflare zone
(Zone:DNS:Edit); warn on a global API key. Never expose credentials in output.

The implemented Cloudflare library takes a zone name, its 32-digit hexadecimal ID, and a single-link, owner-only 0600 credentials file with `dns_cloudflare_api_token = TOKEN`. Restrict this token to DNS editing on that zone when creating it. A global API key is rejected. Local name checks enforce the selected zone. A successful record creation demonstrates write access, but cannot prove the token lacks permission on other zones. The ACME library targets the Cloudflare HTTPS API; propagation queries use a separate credential-free DNS-over-HTTPS request. Each order tags its TXT records, verifies their identities before cleanup and leaves other TXT values in place. Process or host termination can interrupt cleanup; the remote comments identify these records. [Cloudflare record creation](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/create/) · [Deletion](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/delete/)

After issuance/renewal update the managed ssl_certificate/key block, hot-reload
and execute explicit deploy hooks. Test issuance/renewal/revocation with Pebble
offline and Let's Encrypt staging online, never production. Certbot import must
preserve working renewal behavior; existing --nginx/--webroot users remain supported.

### Managed certificate deployment

Start with a running Barbican daemon, its authenticated control socket, and one unambiguous plaintext server with an explicit primary `server_name`. The process executing a mutation needs write access to the configuration prefix. Its protected `managed-certificates/` directory holds a private JSON v1 profile, a 0600 key and a public chain. Use the same operating system account for the daemon and these files, and place all credential storage outside document roots and aliases. The default HTTPS port is 443. Use `--https-port PORT` when testing unprivileged.

```sh
barbican cert import --from-certbot /etc/letsencrypt --dry-run --json
barbican cert import --from-certbot /etc/letsencrypt
barbican cert issue example.org www.example.org --staging --email admin@example.org
barbican cert renew example.org --force
barbican cert renew --all
barbican cert revoke example.org --reason superseded
```

All commands accept `-p PREFIX -c CONFIG --socket PATH --state-dir DIR` and `--json`. A dry run performs local planning and avoids account registration, remote revocation, journal writes, reloads and hooks. With `--ca URL`, use `--ca-bundle /absolute/path.pem` for a private CA. For DNS specify `--challenge dns --dns-provider cloudflare --dns-zone ZONE --dns-zone-id ID --dns-credentials FILE`. A new managed block adds a TLS socket and the PEM paths to the selected virtual server. Existing unmanaged TLS declarations require operator review. A failed configuration test, reload or bounded local HEAD probe restores the preceding deployment. Probes check SNI, the pinned leaf, handshake signature and a 2xx/3xx response. Use `--health-path /ready` to choose a site-specific URL. An explicit `--deploy-hook /absolute/executable` runs after successful commit.

Import reads stable Certbot archive revisions and copies the key and chain. Webroot, nginx and standalone HTTP authenticators migrate to native HTTP-01. Review existing explicit Certbot hooks separately. A DNS import requires explicit scoped provider settings. When the issuer requires EAB, pass `--ca DIRECTORY --eab-kid ID --eab-key-file PATH` on import. The directory must match every imported lineage. The first native renewal uses Barbican's account. Subsequent replacements link native orders when the CA supports ARI. The original Certbot configuration, account, keys and scheduler are left to their operator. Coordinate the original scheduler after cutover. Revocation is a remote CA action and file rollback cannot undo it. [Profile decision](adr/025-native-renewal-profiles.md)

## Security profiles and auditing (phase 6)

Pass a comma-separated selection to apply measures in one transaction, for
example `barbican secure DOMAIN --only tls,headers,hsts --dry-run`. Review the
combined diff and use `--yes` to apply it. The daemon reloads once. A failed
measure leaves the previous configuration active.

### Apply or undo a TLS policy

Preview `barbican secure DOMAIN --only tls --profile intermediate --dry-run` and
apply with `--yes`. The intermediate setting enables TLS 1.2 and 1.3 using the
six ECDHE/AEAD TLS 1.2 suites supported by rustls. The modern and strict settings
enable TLS 1.3 only. All three configure stateful resumption and disable TLS
session tickets. Operator-defined client certificate and OCSP settings are
preserved. To request and validate optional client certificates under TLS 1.3, preview `secure DOMAIN --only tls --profile strict --client-ca /absolute/client-ca.pem --dry-run`. Anonymous clients can still reach the application. An untrusted client certificate produces a TLS alert from Barbican and HTTP 400 from nginx. Applying this option refuses existing client authentication or an unrelated additional trust bundle. Undo restores the previous bytes. [Server-side TLS guidance](https://docs.tlsref.org/server-side-tls.html)

To staple a local OCSP response, configure the issuer trust bundle with
`ssl_trusted_certificate`, then preview `secure DOMAIN --only tls --staple-file /absolute/status.der --dry-run`.
Barbican verifies the signed response against the selected leaf and issuer
before activation. The operator supplies fresh status files. Applying the TLS
measure again preserves the selected response and protocol version. Undo restores
the original site configuration.

The command refuses conflicting server-level directives and protocol changes
that would affect a neighbour on the same socket. Apply, selective undo and
full undo use the managed site's ordinary verification and journal.
[Handshake and undo checks](../tests/admin/secure_tls.py)

### Apply or undo security headers

Preview one managed application with `barbican secure DOMAIN --only headers --dry-run`.
Review the diff, then apply with `--yes`. The measure adds missing nosniff,
same-origin framing, referrer, permissions and CSP Report-Only fields. Existing
operator-defined values take precedence. Review browser features such as
embedding, camera and microphone access before applying. CSP reporting to a
collector requires an operator-configured reporting endpoint.

Use `secure DOMAIN --undo headers --dry-run` to preview selective removal,
then pass `--yes` to apply. Undo retains unrelated edits made since activation.
A v1 transaction ID allows complete rollback of either operation. When a new
server header shadows inherited declarations, the managed block retains their
current values. Reapply after editing the HTTP-level header policy. A split
HTTP/HTTPS site applies the measure to its TLS application. [Format and tests](adr/033-managed-security-measures.md)

Use `barbican secure --all --only headers --dry-run` to review the paths and
changes for every managed site, including disabled sites. Apply with `--yes`
or remove just these blocks with `secure --all --undo headers --yes`.
Each changed site keeps its activation state. The command skips unmanaged
files, commits one v1 transaction and reloads once. A failed health check
restores the original files and checks the restored generation. A batch that
exceeds the journal limit of 128 changed files or 32 MiB of snapshots fails
before writing any site. [Batch and rollback tests](../tests/admin/secure_headers.py)

### Undo all managed security measures

Use `barbican secure DOMAIN --undo --dry-run` to review removal of every
managed security block in the site. Apply with `--yes`. A later operator edit,
the site's enabled state and its certificate configuration survive the change.
Use `barbican rollback ID` to restore the previous policy from its v1 journal
entry. Browsers may continue enforcing a previously cached HSTS policy.

Use `barbican secure --all --undo --dry-run` to preview the same operation
across managed sites. The batch validates before activating and creates one
history entry. An unrecognized measure requires the version that created it.
[Single-site rollback](../tests/admin/secure_hsts.py) · [Multi-site verification](../tests/admin/secure_headers.py)

### Stage HTTP Strict Transport Security

Preview the first deployment on a managed site with a separate HTTPS
application using `barbican secure DOMAIN --only hsts --dry-run`. Apply with
`--yes` to send `Strict-Transport-Security: max-age=300` on HTTPS responses,
including errors. Review any existing operator-defined HSTS first. Plain HTTP
and combined HTTP/TLS application blocks require separate listeners in separate
server blocks before applying this measure.

| Stage | Browser cache lifetime |
| --- | --- |
| `trial` (initial) | 300 seconds |
| `week` | 604800 seconds |
| `month` | 2592000 seconds |
| `year` | 31536000 seconds |

After verifying HTTPS at the current stage, choose the next stage explicitly,
for example `barbican secure DOMAIN --only hsts --hsts-stage week --yes`.
Reapplying without a stage preserves the current value. An explicit earlier
stage shortens the advertised lifetime for clients receiving the new header.
At the year stage, `--hsts-preload --yes` adds `includeSubDomains; preload`.
Check HTTPS availability for every subdomain before this step. Submission to
the browser preload list is a separate operator action. [Preload requirements and removal](https://hstspreload.org/)

Use `barbican secure DOMAIN --undo hsts --yes` to stop advertising HSTS.
A browser that cached the policy may continue to require HTTPS until its
cached lifetime expires. Browser preload removal also takes time. Undoing
either HSTS or browser headers keeps the other measure and its inherited
fields, including duplicates. Both operations use v1 history.
[Shared header ownership](adr/034-shared-header-inheritance.md) · [HSTS expiration](https://datatracker.ietf.org/doc/html/rfc6797#section-8.1)

### Restrict application methods

Preview a managed site's policy with
`barbican secure DOMAIN --only methods --allow-methods GET,HEAD,POST --dry-run`.
Review the methods required by the application before applying with `--yes`.
The guard returns 403 for unlisted methods before application rewrites, files
or backends. On split HTTPS sites it applies to the TLS application. The
canonical plaintext redirect keeps its original behavior. A permitted method
still goes through the application's normal routing and access rules.

Supply a comma-separated list of uppercase method names including HEAD for the
managed health check. Reorderings and duplicates produce the same configuration.
To update the list, apply the new selection. To restore the original configuration,
use `secure DOMAIN --undo methods --yes`. The browser-header measure can be
applied and removed independently. `--all` applies the explicit method list to
every managed application in one transaction. [Method policy differential](../tests/admin/secure_methods.py)

### Hide private paths and backup files

Preview `barbican secure DOMAIN --only hide --dry-run` and review any public
downloads whose names end in `~`, `.bak` or `.sql`. Applying with `--yes`
returns 404 for those paths and dotfiles before dispatch to the application.
The root `/.well-known/` directory remains available for regular discovery
files and ACME challenges. Hidden descendants and backup files remain
protected there. The application uses `server_tokens off`. An existing
site-level declaration stays under the operator's ownership.

Use `secure DOMAIN --undo hide --yes` for selective removal. Reapplying
`hide` and `methods` in either order gives the same policy. If both would
reject a request, `hide` returns 404 first. [Guard comparison and undo](../tests/admin/secure_methods.py)

### Redirect HTTP to the canonical HTTPS site

Once the managed site has an HTTP listener and one configured HTTPS port, run
`barbican secure DOMAIN --only redirect --dry-run` to review the canonical
destination. Apply with `--yes`. The measure returns HTTP 301 for the primary
name and its aliases, preserving the original path and query. The canonical
host comes from the managed site configuration. A browser can cache a 301
and may change a redirected POST to GET. The default generated split site
uses 308, which preserves the request method.

Both separate redirect/application servers and one server serving both protocols
are supported. The HTTPS application retains its own behavior. Use
`secure DOMAIN --undo redirect --yes` to recover the prior HTTP behavior.
A dedicated redirect server already configured for the same canonical 301 needs no change.
[HTTP and TLS comparison](../tests/acme/site_templates.py)

### Protect a PHP application

Preview `barbican secure DOMAIN --only php --dry-run` and apply with `--yes`.
The guard rejects a PHP filename in a URL directory named `uploads`, including
nested directories, mixed case and trailing path info. Regular media remains
available. Each PHP handler must check the script with
`try_files $fastcgi_script_name =404;` or `try_files $uri =404;`. Generated
PHP, WordPress and Laravel sites already have a compatible check. The
ordinary PHP template continues to serve path info for existing scripts.

The measure also suppresses `X-Powered-By` from PHP-FPM replies. Existing
FastCGI field filters remain effective. Check custom upload URL layouts
separately. A non-PHP site has no handlers to change. Apply changes to shared
handler includes at their source. Use `secure DOMAIN --undo php --yes` for
selective removal. [PHP and Laravel comparison](../tests/admin/php_site.py) · [WordPress comparison](../tests/admin/wordpress_site.py)

### Manage content directory permissions

Preview `barbican secure DOMAIN --only fs --dry-run` to see the before and
after modes for effective document roots and alias bases. Apply with `--yes`
to remove group and other write access. Review deployment group access first.
The operation changes those directories themselves and preserves child files,
including writable upload directories. A shared content root requires
coordination with its other sites. Owner write access and ACLs require separate
review.

For a key in `managed-certificates/`, Barbican checks the configured chain and
key paths against the same validated renewal profile. The private store owner
must match the daemon UID authenticated by the control socket. A preview
shows the proposed mode and any UID change. Applying the change sets the
key to mode `0600` and preserves its group. An ownership transfer requires
OS permission to change the UID. Permission history records metadata only.
External keys, including the original Certbot lineage, retain their custody.

Run native certificate issuance, import and renewal under the service account.
If a managed key has drifted, renewal stops before placing an order.
Review the permissions preview before repairing it. Renewal replaces the key
file, so an earlier permissions rollback cannot change its successor.

Use `secure DOMAIN --undo fs --yes` for selective removal or `rollback ID` to
restore the whole transaction. Both require the recorded filesystem identity,
owner, group and mode. A changed inode, symlink or unexpected mode stops the
operation before installation. If an operation is interrupted, use `history`
to find the pending ID and `rollback ID --dry-run` to inspect recovery.
Supply the real directory path when a parent is a symbolic link. Filesystems
must expose creation time. [v3 history](adr/035-permission-transactions.md)

### Declare PHP-FPM writable directories

The optional file `STATE_DIR/fs-profiles/DOMAIN.json` declares a local pool
account and the subtrees that need writes. The administrator provisions this
file with mode `0600` under a private `0700` directory. The state directory,
profile directory and file belong to the account running the administration
command. The domain is the managed site filename. For example, the profile
for a WordPress pool running as `www-data` could contain:

```json
{
  "version": 1,
  "pool_user": "www-data",
  "writable": ["/srv/wordpress/wp-content/uploads"]
}
```

Set `pool_user` to the actual PHP-FPM worker account. Preview with
`barbican secure DOMAIN --only fs --dry-run` and apply with `--yes`.
Each exception must be an existing absolute directory strictly below an
effective document root of this site. Its Unix mode must permit the pool to
write and search, with the other-write bit clear. The pool must be able to
traverse the parents inside that root. Exceptions preserve the complete
subtree. An empty list protects the entire tree. Configure locations outside
the document root separately, such as a Laravel project's private storage.

Outside the exceptions, the command removes group and other write from
directories. A directory owned by the pool, a regular file owned by or
mode-writable to the pool, a symlink, a special file, or a mount crossing
stops planning. Correct ownership or review the declaration before applying.
The check uses Unix mode bits and the account's local groups. Review extended
ACLs and any group overrides in the FPM pool separately. The walk is bounded
to 65,536 entries, 8,192 directories and 64 levels. The v3 transaction limit
also applies. Selective undo and transaction rollback restore directory
metadata and preserve the operator's profile.

### Trust Cloudflare client addresses

`barbican secure --update-cloudflare-ips --dry-run --json` fetches the public Cloudflare edge ranges over HTTPS. Omit `--dry-run` to replace the private cache. A failed refresh preserves the last published bytes. Apply to a Cloudflare-proxied site with `barbican secure DOMAIN --only realip --yes`. Preview changes with `--dry-run`. Reapply the measure after refreshing to deploy new ranges, or use `--undo realip` to restore the previous policy. Existing operator-owned real-IP directives require review before installation. The forwarding header is accepted only from listed peers. Direct clients continue to use their transport address. [Cache format and verification](adr/044-cloudflare-edge-cache.md)

### Select browser policy options

Preview `barbican secure DOMAIN --only headers --csp-report-path /csp-reports --dry-run`.
The site must provide the same-origin handler for incoming reports. Apply with
`--yes` and review reports from the application before choosing
`barbican secure DOMAIN --only headers --csp-enforce --yes`. Promotion requires
an existing managed report-only CSP. The report path survives promotion.

For an application whose popups, embeds and subresources can operate under
same-origin isolation, preview `--cross-origin same-origin`. It sets COOP and
CORP to `same-origin` and COEP to `require-corp`. Third-party resources may
need CORS or CORP headers. Reapplying headers preserves these choices.
`secure DOMAIN --undo headers --yes` removes the measure and restores prior
operator fields. An operator-owned CSP or isolation header requires review
before applying a custom policy.

### Apply site admission limits

`barbican secure DOMAIN --only limits --dry-run` previews per-address zones for the selected site. The initial limits are 100 requests per second, with a burst of 50 admitted immediately, and 32 concurrent requests. Existing explicit or inherited limits keep their configuration. Literal login locations at `/login` or `/wp-login.php` receive a separate five-requests-per-minute bucket with a burst of two when the application has no prior request policy. Generated zone declarations and uses are removed by `secure DOMAIN --undo limits --yes`. The measure also sets a 1 MiB body ceiling when no operator ceiling is inherited. A site or location may lower it with `client_max_body_size`. The measure also sets a ten-second idle timeout between gateway upload reads when there is no inherited `client_body_timeout`. The frontend still enforces a separate overall request deadline.

### Apply a named site profile

`barbican secure DOMAIN --profile intermediate --dry-run` previews admission limits, TLS, canonical HTTPS redirection, protected paths, PHP guards on FastCGI locations, browser headers and staged HSTS. Modern and strict select TLS 1.3. Intermediate also enables TLS 1.2. Include `--allow-methods LIST` to set application-specific methods and `--yes` to apply the complete plan. Independent measures can still be selected using `--only`.

`barbican site new DOMAIN --type static --secure intermediate --dry-run` renders the security policy inside the final HTTPS configuration. The static template allows GET and HEAD. Other templates preserve the application's method set. Use `--yes` to issue and activate. The provisional HTTP-01 configuration uses the existing staged journal. `secure DOMAIN --undo --yes` restores the ordinary site template and retains its certificate. Filesystem ownership and Cloudflare trust require deployment-specific settings. Additional phase 6 goals include the following.

- tls: Mozilla-based policies, modern TLS 1.3, intermediate TLS 1.2/1.3 AEAD,
  strict modern with optional mTLS; OCSP and resumption without static tickets.
- headers: nosniff, referrer/permissions/framing and site-appropriate cross-origin
  headers; CSP starts Report-Only, with optional reporting; enforcement requires
  explicit operator choice.
- limits: body/time/request/connection limits, including login endpoints.
- realip: official HTTPS-fetched Cloudflare ranges, cached and updated through
  --update-cloudflare-ips, CF-Connecting-IP; optional direct-access rejection.
- fs: protect configuration modes and restrict service writes to declared writable directories.

Show changes and risks before applying. Measures that may make a site inaccessible
require --yes or interactive confirmation. Undo must restore original bytes.

### Audit the local configuration

Run `barbican audit DOMAIN --json --fail-on high` or `barbican audit --all`.
Use `-p PREFIX -c FILE` to select the configuration. The command compiles it,
checks named virtual hosts on their configured listeners and reads public
certificate chains and Unix mode bits locally. A missing domain returns an
error. The score is the integer percentage of applicable rules that pass.
Every location covered by a rule must pass. The JSON result names the evaluated
rules. Local output also describes the native HTTP defaults for CONNECT, directory listings and server version disclosure. Both the local and live checks compare the browser policy with the managed baseline. They check framing restrictions, referrer privacy, disabled camera, microphone and geolocation, and CSP restrictions on base URLs and embedded objects. A report-only CSP satisfies the reporting check. Only an enforcing CSP can supply the framing restriction in place of X-Frame-Options. Local checks require these fields on error responses as well. `--min-severity` filters displayed findings. `--fail-on` independently
sets the exit threshold, including for findings hidden from the display.

The auditor evaluates in-memory rewrite and access decisions for six private file names with a synthetic unauthenticated GET. It also checks permanent HTTP redirection to the site’s HTTPS port with the original path and query. Telemetry checks apply the same decisions to `/metrics`, `/stub_status` and `/nginx_status` with and without a trailing slash. On static routes, a descriptor-relative metadata lookup checks for the resource and eligible gzip variant. A reachable application handler or an inconclusive lookup produces a finding. The audit never reads the contents of these paths or queries a backend.

Other rules cover HTTPS availability, TLS 1.3, a positive HSTS max-age and
nosniff on success and error responses, certificate validity dates, leaf hostname
coverage, key and site file permissions and non-loopback plaintext upstreams.
The certificate check uses the configured chain and local clock. Each adjacent pair must have a valid issuer signature, matching issuer name and signing CA permissions. The JSON report lists the effective cipher suites by listener before certificate and client selection. Public trust and live responses are checked separately.

### Observe the HTTPS endpoint

`barbican audit --external https://example.org --json` verifies TLS 1.2 and 1.3
independently and sends HEAD / on each established connection. It reports the
peer address, negotiated cipher, root status and observed HSTS and nosniff
policies. A TLS-1.3-only site can pass. Neither connection verifying produces
a failing exit status. The command accepts the local audit severity flags.
Responses are bounded and redirects are reported at the selected origin.
For a private rehearsal, add `--resolve 127.0.0.1 --ca-bundle /path/to/ca.pem`.
This retains SNI and hostname checks. If a CDN terminates TLS, this command
observes the CDN. Public grading remains deferred.

### Assess an nginx configuration

Run `barbican migrate --from /etc/nginx` against the directory containing
`nginx.conf`. The command reads the source tree, expands includes and reports
each directive's matrix status, scope and location. Data rows in maps, address
tables and MIME types are omitted. Use `--json` for the report. The assessment
is read-only and also accepts `--dry-run`.

Exit status 0 means the expanded configuration compiled under Barbican's
strict serving rules. Exit status 1 reports a blocking error. A directive
name can have a supported matrix entry while a particular argument or context
still blocks migration. Fix the reported location in a candidate copy and
rerun to find the next compiler error. Deployment checks for certificates,
filesystem permissions, active listeners and application responses follow
separately. [Migration test](../tests/admin/migrate.py)

### Rehearse a migration alongside nginx

1. Run `barbican migrate --from /etc/nginx --dry-run --json` on the source host. Record the service ports, PHP-FPM pools, upstreams, certificate owner and renewal method. Resolve every strict compiler diagnostic in a separate candidate tree.
2. Install the development package in a disposable Debian 13 instance. Copy the candidate configuration and its includes there. Provision readable document roots, private credentials and dedicated PID, socket, log and state paths. Use distinct loopback ports for the candidate. Keep one renewal owner for each certificate.
3. Validate each candidate with its own prefix and configuration, for example `barbican -p /etc/barbican -c barbican.conf -t`. Start the instance under its service account. Compare a static file, a missing path and an actual application response on both listeners, using the same Host header. For TLS, use the expected hostname, CA and SNI. Verify the served certificate and renewal ownership before cutover.
4. Rehearse reload, access-log rotation, graceful shutdown, and any PHP or transport traffic the site depends on. Compare response bytes, statuses and logs. Verify a rollback by directing the test traffic back to the original listener. The read-only migration report and a successful syntax check cover different parts of this rehearsal.
5. For a shared nginx host, arrange the change on the selected virtual host or at the existing frontend after rehearsal. Keep the known-good listener and configuration available for rollback. The current development package binds loopback and its release performance gates are recorded in the roadmap.

[Debian installation](../packaging/README.md#build-and-test-a-debian-package) · [Release measurements](validation.md#phase-8-native-debian-static-comparison)

### Check the local installation

Run `barbican doctor` or `barbican doctor --json` using the same `-p`, `-c`,
`--state-dir` and `--socket` as the daemon. It compiles the configuration,
checks local identities, permissions, certificate validity and pending history,
compares the control socket reply with the daemon PID, and connects to the
configured loopback ports. A managed certificate needs either active daemon
renewal or a renewal timer. On Linux with systemd the command queries
`barbican-renew.timer` when the daemon does not own renewal. An unavailable
scheduler or approaching expiry produces a warning. For each native ACME
key, `key_permissions` verifies the private store owner against the service
UID reported by the kernel on the control connection. Different owners
produce an error. When the service is unreachable, the check can report
the on-disk permissions but cannot confirm the live custodian.

The `auth_basic_user_file` check inspects metadata for each effective
password file. A missing file, a non-regular file, multiple hard links,
a world-write bit or a file inside any configured content root or alias
produces an error. Group write or world read produces a warning. A parent
directory symlink is resolved when checking the file's location. The check
reads no usernames or hashes and does not change permissions.

The `content_directory_mode` check reports each configured document root
and alias base once. A missing path, a final symlink or a world-write bit
produces an error. A group-write bit produces a warning for review against the
deployment group's membership. The result describes Unix mode bits on the
directory itself. ACLs, child files and the service user's ownership require
separate review.

Errors produce exit status 1. JSON always includes the checks and the
`healthy` result for a completed diagnostic run. A stopped service is reported
as an error. The command leaves the daemon, state and configuration unchanged.
[Local operational checks](../tests/admin/doctor.py)

The phase gate requires maximum local score for a new intermediate-profile site,
and byte-exact undo. The release owner deferred the public A+ assessment for phase progression. A new site starts HSTS at five minutes. Evaluate A+ after moving the isolated test site through the week, month and year HSTS stages.
External service criteria must be recorded; local scores cannot substitute for
live external evidence. A terminal wizard is optional after v1.0 and only composes
the same commands.

## Automatic renewal

At the top level, `barbican_acme on;` enables the daemon worker after the configuration is active. Set `BARBICAN_CONTROL_SOCKET` before starting the daemon. A successful reload applies a policy change. The optional `barbican_acme_email admin@example.org;` supplies the default contact for newly created or imported profiles.

The worker and `cert renew --all --scheduled` share the configured prefix, control socket and private state directory (`BARBICAN_STATE_DIR`, default `/var/lib/barbican`). A systemd timer can invoke the command twice daily with a randomized delay. It checks the authenticated daemon and yields when in-process renewal is active. Each eligible certificate uses a separate deployment transaction. The CA's chosen renewal window is cached for the exact installed leaf. The client refreshes the window after Retry-After and falls back to 30 days before expiry when the CA supplies no usable window. [Linux units](../packaging/README.md)

## Restoring a deployment

Choose the transaction ID from `barbican history --json`. Use the same state directory, configuration prefix and control socket as the original operation.

```sh
barbican rollback ID -p /etc/barbican -c barbican.conf --dry-run --json
barbican rollback ID -p /etc/barbican -c barbican.conf
```

The preview checks snapshot digests and current path state and lists affected paths without exposing private data. Applying the rollback restores the old files, tests the configuration, reloads the same daemon and checks the affected site over HTTP or TLS. Repeating a completed rollback skips the reload. A failed check after an explicit rollback reinstalls the committed generation. Recovery of an interrupted rollback also returns to that generation. The command refuses to undo recorded CA revocation. When the CA reports that a restored predecessor was already replaced, its next renewal can obtain a fresh order. [ACME replacement rules](https://www.rfc-editor.org/rfc/rfc9773.html#section-5)

## Using Certbot's nginx authenticator

Install the executable `packaging/certbot/barbican-nginx` beside the Barbican binary. Point Certbot at the adapter and the directory containing the running instance's `nginx.conf`. The adapter uses this directory as its prefix, so start Barbican with the same prefix. For example, on a dedicated test instance:

```sh
certbot certonly --staging --nginx --nginx-ctl /usr/local/bin/barbican-nginx \
  --nginx-server-root /etc/barbican -d www.example.org
```

Certbot temporarily adds a challenge location, validates the configuration through Barbican, and reloads the daemon. The adapter reports the nginx compatibility target and the actual Barbican version and TLS provider. Certbot warns that the derivative is unofficial. It records the authenticator for subsequent renewals. For automatic installation, use the portable TLS profile below.

### ACME external account binding

For a CA requiring HS256 external account binding, use `cert issue NAME --ca URL --eab-kid ID --eab-key-file /absolute/path`. The file must contain the issuer's unpadded base64url MAC key, be owned by the account running the command, and have mode 0600. The private renewal profile records the identifier and path. Account keys are generated and saved before registration and isolated by issuer and external key identifier. After registration the native client restores its account without reading the MAC key. [RFC 8555, section 7.3.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.4)

## Installing HTTPS with Certbot

The packaged `options-ssl-nginx.conf` enables TLS 1.2 and TLS 1.3, the six TLS 1.2 ECDHE-AEAD suites, and a 10 MiB shared session cache. It disables stateless tickets. Barbican's strict configuration check rejects unsupported DHE-RSA suites, including when a cipher list also contains supported suites.

For a **fresh** Certbot configuration directory dedicated to Barbican, copy the packaged TLS policy into the directory before running the installer. Existing Certbot installations can keep using their own configuration directory. The following example uses Let's Encrypt staging.

```sh
mkdir -m 0700 /etc/letsencrypt-barbican &&
  install -m 0644 packaging/certbot/options-ssl-nginx.conf /etc/letsencrypt-barbican/options-ssl-nginx.conf
certbot run --staging --nginx --no-redirect --config-dir /etc/letsencrypt-barbican \
  --nginx-ctl /usr/local/bin/barbican-nginx --nginx-server-root /etc/barbican -d www.example.org
certbot renew --config-dir /etc/letsencrypt-barbican
```

Certbot preserves a locally provided TLS include and may warn that future bundled policy updates need manual review. The loopback integration installed HTTPS, forced a renewal, checked both served leaves against Certbot's live certificates and fetched a second virtual host throughout. The installed configuration passed both `barbican -t` and `nginx -t`. [Installer test](../tests/acme/certbot_installer.py)
