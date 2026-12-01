# 027. Authenticate OCSP staples before opening them to clients

A TLS identity retains its original certified key and a second key carrying a fresh OCSP response. Start and reload validate an explicit file. For an HTTP AIA, the handshake schedules a bounded fetch and can finish before the responder replies. Each identity owns its refresh state. A new generation gets independent state.

Use RustCrypto's x509-ocsp 0.2 and x509-cert 0.2 for typed DER. Their MIT OR Apache-2.0 licenses match the workspace. Both come from RustCrypto's formats repository. Signature verification uses the existing AWS-LC provider with x509-parser. Hyper, Tokio and rustls already serve the HTTP and TLS paths. The locked dependency graph passed cargo-deny and cargo-audit.

Check the serial and both issuer hashes, responder identity, issuer or delegated signing authority, signature, status and time window. Require explicit trust anchors when verification is enabled. Reject unsupported critical response extensions. Responses without nextUpdate expire one day after thisUpdate. Protocol and nginx references are [RFC 6960](https://datatracker.ietf.org/doc/html/rfc6960) and the [nginx SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_stapling).
