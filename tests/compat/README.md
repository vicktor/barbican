# Configuration differential checks

Build Barbican, then run:

```sh
cargo build --locked --bin barbican
python3 tests/compat/config_syntax.py --nginx /path/to/nginx
```

The harness requires a real nginx with HTTP TLS and built-in stream/ssl_preread,
plus the openssl command for an ephemeral test certificate. It never starts a
server. Both tools receive identical files; Barbican additionally gets the
explicit lenient policy through -g. No runtime directive is marked compatible
on this evidence. Errors must have equal filenames and line numbers, not merely
both fail. Include -T output must match byte for byte. Failed infrastructure or
missing binaries fail the harness instead of silently skipping.

Linux CI builds a checksum-pinned nginx 1.28.0 with
`scripts/build-nginx-reference.sh`. It is a historical parser reference only;
do not deploy it. Barbican does not link OpenSSL. These are original test cases,
not copied nginx-tests cases. Add multiple nginx versions, more malformed input,
libc-glob edges and full semantic differentials before claiming compatibility.
