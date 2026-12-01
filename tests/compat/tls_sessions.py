"""Compare usable TLS session tickets and expiry against the reference nginx."""
import argparse
from pathlib import Path
import socket
import ssl
import tempfile
import time

from tls_http import keypair, running


def request(port, ctx, session=None):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
        with ctx.wrap_socket(raw, server_hostname="one.test", session=session) as tls:
            tls.sendall(b"GET / HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n")
            response = bytearray()
            while chunk := tls.recv(4096):
                response.extend(chunk)
            assert b" 200 OK" in response and response.endswith(b"ok")
            return tls.session, tls.session_reused


def exercise(binary, nginx):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "html").mkdir()
        (base / "logs").mkdir()
        cert, key = keypair(base, "sessions")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        conf = base / "site.conf"
        for http, server, lifetime in [
            ("", "", 300),
            ("ssl_session_timeout 1m;", "", 60),
            ("ssl_session_tickets on;", "ssl_session_tickets off;", 0),
            ("ssl_session_tickets off;", "ssl_session_tickets on; ssl_session_timeout 2s;", 2),
        ]:
            conf.write_text(f"""events {{}} http {{ {http}
                server {{ listen 127.0.0.1:{port} ssl; root html; server_name one.test;
                ssl_certificate {cert}; ssl_certificate_key {key}; {server} return 200 ok; }}
            }}""")
            args = [binary, "-c", conf, "-p", str(base) + "/"]
            with running(args + (["-g", "daemon off;"] if nginx else []), port):
                expiring = []
                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                    ctx = ssl.create_default_context(cafile=str(cert))
                    ctx.check_hostname = False
                    ctx.maximum_version = ctx.minimum_version = version
                    first, reused = request(port, ctx)
                    assert not reused
                    second, reused = request(port, ctx, first)
                    assert reused == bool(lifetime), (binary, version, http, server, reused)
                    if lifetime:
                        assert first.has_ticket and first.ticket_lifetime_hint == lifetime
                    if lifetime == 2:
                        expiring.append((ctx, second))
                if expiring:
                    time.sleep(3)
                    for ctx, session in expiring:
                        assert not request(port, ctx, session)[1]
        conf.write_text(f"""events {{}} http {{ ssl_session_cache shared:sites:1m;
            ssl_session_timeout 2s; ssl_session_tickets off;
            server {{ listen 127.0.0.1:{port} ssl; root html; server_name one.test;
            ssl_certificate {cert}; ssl_certificate_key {key}; return 200 ok; }}
        }}""")
        with running(args + (["-g", "daemon off;"] if nginx else []), port):
            expiring = []
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                ctx = ssl.create_default_context(cafile=str(cert))
                ctx.check_hostname = False
                ctx.maximum_version = ctx.minimum_version = version
                first, reused = request(port, ctx)
                assert not reused
                assert first.has_ticket == (version == ssl.TLSVersion.TLSv1_3)
                second, reused = request(port, ctx, first)
                assert reused, (binary, "stateful resumption", version)
                expiring.append((ctx, second))
            time.sleep(3)
            for ctx, session in expiring:
                assert not request(port, ctx, session)[1]
    print(f"{Path(binary).name} passed TLS 1.2/1.3 resumption, disabled tickets, inherited policy and expiry.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", required=True, type=Path)
    args = parser.parse_args()
    exercise(args.nginx, True)
    exercise(args.barbican, False)
