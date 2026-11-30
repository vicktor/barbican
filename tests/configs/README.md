# Configuration corpus

`cases.txt` lists the eight portable complete configurations exercised by the
loader and CLI. They are syntax/loading fixtures, not claims of working hosting.

| Case | Provenance and adaptation |
| --- | --- |
| nginx-org | Official nginx/pkg-oss Debian package config; includes/logs/PID made portable, user omitted; original retained |
| debian | Debian 13 source package 1.26.3-3+deb13u11; original default vhost and PHP snippet retained, relative include layout, local log/PID paths and unprivileged test ports |
| wordpress | Barbican-authored representative WordPress/PHP-FPM configuration with Debian's actual PHP snippet |
| laravel | Barbican-authored representative Laravel public-root/front-controller configuration |
| fastapi | Barbican-authored FastAPI/gunicorn Unix upstream configuration |
| websocket | Barbican-authored map/Upgrade/Connection fixture following nginx documentation |
| stream | Barbican-authored SNI routing fixture with map/upstream/ssl_preread |
| certbot | Output of the official Certbot nginx plugin enabling TLS, installing certificate paths and adding an HTTP redirect, with ports 8443/8080 supplied to the plugin |

`originals/` contains unmodified official nginx/Debian files and actual Certbot
parser fixtures, including non-UTF-8 comments and multiline quotes. Raw originals
are syntax-tested without opening their absolute production include paths.
`sources.json` records their SHA-256 values. No private keys are committed.

Upstream sources:

- https://github.com/nginx/pkg-oss/blob/master/debian/debian/nginx.conf (retrieved 2026-11-30)
- https://nginx.org/download/nginx-1.28.0.tar.gz (shared MIME/CGI files; BSD-2-Clause, license in originals/nginx-org/LICENSE)
- https://security.debian.org/debian-security/pool/updates/main/n/nginx/nginx_1.26.3-3+deb13u11.debian.tar.xz (BSD-2-Clause for copied conf files; full notice in originals/debian/COPYRIGHT)
- https://github.com/certbot/certbot/tree/a1062397866f1c4d46587fc4b9eb1609ff9a34a8/certbot/src/certbot/_internal/tests/plugins/nginx/testdata/etc_nginx (Apache-2.0; LICENSE.txt and REVISION retained)
- https://nginx.org/en/docs/http/websocket.html
- https://laravel.com/docs/deployment#nginx
- https://docs.gunicorn.org/en/stable/deploy.html

Filesystem paths, user/log settings and privileged listener ports are normalized in the two
portable distribution cases. Original files retain all bytes. The certbot case
requires temporary test certificates for reference nginx -t; the differential
harness creates these. Imported production Certbot installations and renewal
behavior belong to phase 4.

To reproduce the checked-in Certbot output, install `certbot==5.10.0` and
`certbot-nginx==5.1.0` in a disposable Python 3.11+ environment. From the
repository root, run `python tests/compat/generate_certbot_fixture.py > /tmp/barbican-generated.conf`
and `cmp /tmp/barbican-generated.conf tests/configs/certbot/nginx.conf`.
The script calls the plugin's configuration editor offline. The options file
comes from the [nginx plugin](https://github.com/certbot/certbot/tree/v5.1.0/certbot-nginx).
The public DH parameters come from [Certbot](https://github.com/certbot/certbot/tree/v5.10.0/certbot).
Both packages use Apache-2.0. The reference test generates its own temporary key.
