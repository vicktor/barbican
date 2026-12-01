# 030. Serve local WSGI and SCGI applications

Accepted 2026-12-01.

## Context

Phase 5 includes applications that speak the uwsgi wire protocol or SCGI. They
receive CGI variables like PHP-FPM, but have different request framing and
return a byte stream.

## Decision

Use the existing barbican-uwsgi crate for both wire formats. The frontend
evaluates CGI variables with the same request context as FastCGI and checks
backend replies with its existing bounded CGI parser. A location selects a
fixed local socket and uses the parameter scope for its protocol. Standard
WSGI requests use zero modifiers. Process-management settings stay in the
application server. The application owns its worker lifecycle.

Each exchange opens one connection under a deadline. The writer sends the
framed environment and binary body while the reader collects a bounded
response. A complete early response can finish a pending upload. Malformed
framing, incomplete bodies and unavailable applications produce gateway errors.

## Verification

A loopback comparison covers the nginx parameter files, GET, HEAD, binary
POST, repeated response fields and an absent backend over Unix and TCP.
It also runs a Python application under uWSGI.
[Comparison](../../tests/compat/application_gateways.py) · [uwsgi wire format](https://uwsgi-docs.readthedocs.io/en/latest/Protocol.html) · [SCGI specification](https://python.ca/scgi/protocol.txt)
