# 039. Confine the static Linux daemon before starting workers

The optional main-context directive `barbican_sandbox on;` installs a Landlock
filesystem policy and a native-ABI seccomp allowlist after dropping credentials
and before starting Tokio. Strict configuration testing installs the same filters
in the checker. A missing kernel feature or an unsupported configuration fails
startup. The default is off.

Landlock ABI 3 covers file truncation. Rules grant read access to the main
configuration directory, document roots and alias bases, and individual external
password, certificate, trust, OCSP and system time-zone files. PID and log
directories must be separate from read-only resources. A log directory permits
file creation and writes for log rotation. The PID directory also permits reads,
truncation and removal. Rules pin a filesystem object. A change to an individual
file grant or directory identity requires a restart. Inherited open descriptors
remain usable. Landlock does not hide file metadata.

The seccomp filter admits the static runtime's file operations, TCP listener families selected by the configured addresses,
thread creation, scheduling and signals. Outbound connect and program execution
are absent. The foreground daemon supports signal-based reload, reopen, stop and
quit. Reload compares effective permissions against startup before publishing a
new generation. A different profile requires a supervisor restart.

The initial profile excludes application gateways, daemon renewal, online OCSP,
the management socket, systemd notification, offline health probes and live
binary replacement. These operations need their own resource grants and tests.

The Linux-only dependencies are the Landlock project's safe Rust interface
(MIT OR Apache-2.0) and rust-vmm's seccompiler (Apache-2.0 OR BSD-3-Clause).
The filter is assembled in Rust without the optional JSON compiler. Workspace
crates retain their unsafe-code prohibition.
