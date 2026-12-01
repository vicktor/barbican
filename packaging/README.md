# Running Barbican under systemd

The service in `systemd/barbican.service` expects the release binary at
`/usr/local/bin/barbican`, its configuration at `/etc/barbican/barbican.conf`
and a readable document root at `/srv/barbican`. The sample serves loopback
port 18081. Install the service under `/etc/systemd/system/` and reload the
manager before starting it. It requires systemd 253 or newer for notify-reload.

Systemd allocates the service account, runtime directory and log directory.
The sample writes its PID under `/run/barbican` and access log under
`/var/log/barbican`. Readiness follows signal registration, successful listener
setup and PID publication. Use `systemctl reload barbican` for HUP and
`systemctl stop barbican` for graceful shutdown. Check `systemctl status
barbican` for the outcome of a reload, including continued service under the
old configuration. The service runs with no capabilities or privilege escalation.

For a buffered proxy under the packaged service, set
`proxy_temp_path /run/barbican/proxy_temp;` in the http block, or give the
service a writable cache directory on the desired filesystem. The service
treats its configuration prefix under `/etc` as read-only. Choose the file
limit with the capacity of that filesystem in mind.

For activation on first connection, install `systemd/barbican.socket` beside
the service and `systemd/socket-activation.conf` as
`/etc/systemd/system/barbican.service.d/socket-activation.conf`. Stop the
standalone service, run `systemctl daemon-reload` and enable and start
`barbican.socket`. The socket unit must match one configured listener. Systemd passes
that socket through standard input. Barbican binds additional configured addresses
itself; a reload must retain the socket supplied by systemd. Standard output and
standard error go to the journal. Change that address in
both files and restart the socket and service together. Stop the socket when
taking an activated site offline so incoming connections cannot reactivate it.

The repository ships sample units. Debian package installation belongs to phase 8.

For binary upgrades, send SIGUSR2 to the running instance, verify the successor,
then SIGQUIT the PID recorded in `.oldbin`. The retiring MainPID transfers
supervision to the successor so the unit can reload it normally. Both direct
and socket-activated services use the same procedure.
