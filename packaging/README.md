# Running Barbican under systemd

The service in `systemd/barbican.service` expects the release binary at
`/usr/local/bin/barbican`, its configuration at `/etc/barbican/barbican.conf`
and a readable document root at `/srv/barbican`. The sample serves loopback
port 18081. Install the service under `/etc/systemd/system/` and reload the
manager before starting it. It requires systemd 253 or newer for notify-reload.

For a new installation with managed TLS keys, provision a persistent service
account before starting the daemon or timer. From the repository root, run:

```sh
sudo install -D -m 0644 packaging/sysusers.d/barbican.conf /etc/sysusers.d/barbican.conf
sudo systemd-sysusers /etc/sysusers.d/barbican.conf
```

The rule allocates a local UID and group and uses a non-login shell. On a
machine with an existing static `barbican` account, sysusers preserves its
UID, primary group and home directory. For an installation already using
transient ownership, inspect the current store owner before planning migration.
The units use the static account when present. Systemd creates the runtime
and log directories. [systemd account selection](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#DynamicUser=)
The sample writes its PID under `/run/barbican` and access log under
`/var/log/barbican`. Readiness follows signal registration, successful listener
setup and PID publication. Use `systemctl reload barbican` for HUP and
`systemctl stop barbican` for graceful shutdown. Check `systemctl status
barbican` for the outcome of a reload, including continued service under the
old configuration. The service runs with no capabilities or privilege escalation.

Both the daemon and renewal timer's service use a native-architecture
`@system-service` syscall filter. The daemon unit also permits installing its own Landlock and seccomp filters. Both units restrict namespace creation,
set-ID file creation and real-time scheduling, and protect the kernel log,
clock, modules and tunables. The renewal service uses the same
write-or-execute memory restriction as the daemon. The service test inspects
the process's active seccomp mode and exercises renewal, reload and
binary replacement under these units. [Service test](../tests/service/systemd.py)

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

For automatic renewal using systemd, install `barbican-renew.service` and
`barbican-renew.timer` beside the daemon unit, run `systemctl daemon-reload`
and `systemctl enable --now barbican-renew.timer`. Check the next run with
`systemctl list-timers barbican-renew.timer`. The timer shares the daemon's
private state at `/var/lib/barbican/state` and its control socket. Use that
state directory for manual commands too. For keys stored under `/etc`,
provision a persistent service account named `barbican` so file ownership
remains valid across restarts. The units permit writes in the existing
managed-certificates directory. Provision that directory with mode 0700,
owned by the service account, before installing managed certificates. First
deployment also needs write access to the site configuration directory for
the atomic configuration edit. Subsequent renewal updates the certificate
material in the managed directory. The timer worker shares the daemon log mount so its configuration checker can reopen access logs under DynamicUser. The checker installs the configured Landlock and seccomp restrictions before requesting the live reload.
