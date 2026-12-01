# 040. Derive TCP port grants from PHP-FPM pools

A sandboxed daemon serving a TCP FastCGI location requires Landlock ABI 4.
Each effective `fastcgi_pass`, including a resolved named pool, adds its
numeric loopback address to the startup policy. Seccomp admits TCP stream
sockets for the required address families and allows `connect` for this
profile. Socket creation admits the default TCP protocol and explicit TCP. The
signal driver can create a connected Unix stream pair. Application writes use
connected streams. Landlock permits TCP connections to the configured destination ports.
A static-only daemon continues to deny outbound connect and requires ABI 3.

Landlock TCP network rules operate on destination ports across addresses.
Barbican's FastCGI transport always connects to the configured loopback address.
Deployments that require kernel-level IP isolation as well as port isolation
can run the frontend and pool in a loopback-only network namespace. The PHP-FPM
process remains responsible for interpreter extensions and its own file access.
Hot reload may reuse a pool. A change to the set of endpoints requires a restart.

The native kernel test connects to one permitted listener and receives EACCES
for another reachable listener on a different port. The application differential
uses an actual PHP-FPM pool and the same portable site configuration as nginx.
