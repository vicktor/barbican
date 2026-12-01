# 028. Serve PHP through a local FastCGI pool

Accepted 2026-12-01.

## Context

The HTTP reverse proxy can reach a PHP site through its HTTP frontend. Direct
PHP-FPM support needs binary FastCGI framing, CGI parameters, and agreement
between the frontend and pool on which script a request selects.

## Decision

Keep PHP and its worker lifecycle in an externally managed pool. Compile
`fastcgi_pass` to an absolute Unix socket or numeric loopback address. Resolve
the script using the existing location, index, root and file checks before
opening the backend connection. Enforce a verified filename expression.
PHP-FPM must see the same protected document tree when it reopens the file.

Use a safe Rust FastCGI/1 responder client with one request per connection.
Read output while writing input so an application can reply before consuming
its entire body. Bound records, parameters, headers, body sizes and elapsed
time. Forward CGI status, duplicate end-to-end fields and application data.
Reject ambiguous framing and unsupported X-Accel response controls.

## Consequences

PHP applications can share static assets and use a front controller and Debian
FastCGI includes. Administrators size the FPM pool separately. Streaming,
backend connection reuse and remote pools require further design and evidence.
[FastCGI specification](https://fastcgi-archives.github.io/FastCGI_Specification.html) · [nginx FastCGI module](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html) · [Verification](../validation.md#direct-php-fpm)
