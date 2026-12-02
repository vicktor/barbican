#!/bin/sh
# Run only inside a fresh, disposable Debian container; the caller installs the package.
set -eu
binary=/usr/sbin/barbican
conf=/etc/barbican/barbican.conf
test -x "$binary"
test -z "$(find /etc/nginx -type f 2>/dev/null)"
install -d -o barbican -g barbican /run/barbican /var/log/barbican
barbican() {
    runuser -u barbican -- "$binary" -p /etc/barbican -c "$conf" "$@"
}
barbican -t
barbican &
daemon=$!
trap 'kill "$daemon" 2>/dev/null || true' EXIT
for i in $(seq 1 50); do
    if test -s /run/barbican/barbican.pid; then break; fi
    sleep .1
done
fetch() {
    python3 -c 'import urllib.request; assert b"Barbican is serving" in urllib.request.urlopen("http://127.0.0.1:18081/", timeout=3).read()'
}
fetch
logrotate --force --state /tmp/barbican-logrotate.state /etc/logrotate.d/barbican
for i in $(seq 1 30); do
    fetch
    if test -s /var/log/barbican/access.log; then break; fi
    sleep .1
done
test -s /var/log/barbican/access.log.1
test -s /var/log/barbican/access.log
python3 -B "$(dirname "$0")/debian-reload.py"
fetch
barbican -s quit
wait "$daemon"
trap - EXIT
test ! -e /run/barbican/barbican.pid
