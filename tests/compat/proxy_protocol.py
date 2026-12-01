"""Compare listener-level PROXY metadata over successive HTTP requests to local origins."""
import argparse
from contextlib import ExitStack
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler
from ipaddress import ip_address
import json
from pathlib import Path
import socket
import struct
import tempfile
import time

from proxy_retries import origins
from static_http import running


class Observer(BaseHTTPRequestHandler):
    def do_GET(self):
        names = ("X-Client", "X-Peer", "X-Source", "X-Port", "X-Dest", "X-Dest-Port")
        data = json.dumps([self.headers.get(key) for key in names]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def binary(command, family, payload):
    return b"\r\n\r\n\0\r\nQUIT\n" + struct.pack("!BBH", 0x20 | command, family, len(payload)) + payload


def exercise(program, name):
    peer = "127.0.0.1"
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-protocol-")))
        (base / "html").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        (base / "logs").mkdir()
        ports, _ = origins(stack, Observer, "A")
        with socket.socket() as a, socket.socket() as b:
            a.bind((peer, 0))
            b.bind((peer, 0))
            ready, port = a.getsockname()[1], b.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    root html;
    real_ip_header proxy_protocol;
    proxy_set_header X-Client $remote_addr;
    proxy_set_header X-Peer $realip_remote_addr;
    proxy_set_header X-Source $proxy_protocol_addr;
    proxy_set_header X-Port $proxy_protocol_port;
    proxy_set_header X-Dest $proxy_protocol_server_addr;
    proxy_set_header X-Dest-Port $proxy_protocol_server_port;
    server {{ listen 127.0.0.1:{ready}; }}
    server {{ listen 127.0.0.1:{port} proxy_protocol; server_name trusted;
        set_real_ip_from 127.0.0.1;
        location / {{ proxy_pass http://127.0.0.1:{ports[0]}; }}
    }}
    server {{ listen 127.0.0.1:{port} proxy_protocol; server_name ordinary;
        location / {{ proxy_pass http://127.0.0.1:{ports[0]}; }}
    }}
}}
""")
        args = [program, "-p", str(base) + "/", "-c", "site.conf"]
        stack.enter_context(running(args + (["-g", "daemon off;"] if name == "nginx" else []), ready, name))
        cases = []
        for src, dst, kind, family in [
            ("192.0.2.41", "198.51.100.8", b"TCP4", 0x11),
            ("2001:db8::17", "2001:db8::a", b"TCP6", 0x21),
        ]:
            text = b" ".join((b"PROXY", kind, src.encode(), dst.encode(), b"43210", b"443\r\n"))
            payload = ip_address(src).packed + ip_address(dst).packed + struct.pack("!HH", 43210, 443)
            fields = [src, "43210", dst, "443"]
            cases += [(text, fields), (binary(1, family, payload + b"\x01\x00\x02h2"), fields)]
        cases += [(b"PROXY UNKNOWN\r\n", [None] * 4), (binary(0, 0, b""), [None] * 4)]
        for header, fields in cases:
            with socket.create_connection((peer, port), timeout=3) as sock:
                for i, host in enumerate(["trusted", "ordinary", "trusted"]):
                    request = f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
                    if i == 0 and header.startswith(b"PROXY TCP6"):
                        sock.sendall(header)
                        time.sleep(0.01)
                        sock.sendall(request)
                    else:
                        sock.sendall((header if i == 0 else b"") + request)
                    response = HTTPResponse(sock)
                    response.begin()
                    observed = json.loads(response.read())
                    client = fields[0] if host == "trusted" and fields[0] else peer
                    assert (response.status, observed) == (200, [client, peer, *fields]), (name, host, observed)
                    response.close()
        with socket.create_connection((peer, port), timeout=3) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: trusted\r\n\r\n")
            assert sock.recv(1) == b"", name
        print(f"{name}: verified 18 requests across six PROXY v1/v2 connections, peer trust and mandatory preambles.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
