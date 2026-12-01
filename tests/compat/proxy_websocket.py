"""Compare a real WebSocket handshake and bidirectional frames through a fixed HTTP origin."""
import argparse
import base64
from contextlib import ExitStack, closing
import hashlib
from http.client import HTTPConnection, parse_headers
from http.server import BaseHTTPRequestHandler
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

from proxy_retries import origins
from static_http import running

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def accept(key):
    return base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()


def frame(opcode, payload, masked=False, final=True):
    size = len(payload)
    extra = b""
    if size >= 65536:
        size, extra = 127, struct.pack("!Q", size)
    elif size >= 126:
        size, extra = 126, struct.pack("!H", size)
    head = bytes([(128 if final else 0) | opcode, (128 if masked else 0) | size]) + extra
    if masked:
        mask = os.urandom(4)
        head += mask
        payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
    return head + payload


def read_frame(stream, masked=False):
    a, b = stream.read(2)
    assert bool(b & 128) == masked
    size = b & 127
    if size == 126:
        size, = struct.unpack("!H", stream.read(2))
    elif size == 127:
        size, = struct.unpack("!Q", stream.read(8))
    assert size <= 131072
    mask = stream.read(4) if masked else None
    data = stream.read(size)
    assert len(data) == size
    if mask:
        data = bytes(byte ^ mask[i % 4] for i, byte in enumerate(data))
    return a & 15, bool(a & 128), data


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/plain":
            assert self.headers.get("Upgrade") is None
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.send_header("X-Origin-Port", str(self.client_address[1]))
            self.end_headers()
            self.wfile.write(b"plain")
            return
        assert self.request_version == "HTTP/1.1"
        assert self.headers["Upgrade"].lower() == "websocket"
        assert self.headers["Connection"].lower() == "upgrade"
        if self.path == "/reject":
            self.send_response(403)
            self.send_header("Content-Length", "6")
            self.end_headers()
            self.wfile.write(b"denied")
            return
        key = self.headers["Sec-WebSocket-Key"]
        assert self.headers["Sec-WebSocket-Version"] == "13"
        assert self.headers["Sec-WebSocket-Protocol"] == "chat"
        head = (f"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                f"X-Origin-Port: {self.client_address[1]}\r\nSec-WebSocket-Accept: {accept(key)}\r\nSec-WebSocket-Protocol: chat\r\n\r\n").encode()
        # The first server frame can be read from TCP alongside the HTTP response head.
        self.wfile.write(head + frame(1, b"welcome"))
        self.close_connection = True
        if self.path == "/idle":
            assert self.rfile.read(1) == b""
            return
        while True:
            op, fin, payload = read_frame(self.rfile, masked=True)
            self.wfile.write(frame(10 if op == 9 else op, payload, final=fin))
            if op == 8:
                return

    def log_message(self, *_):
        pass


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-upgrade-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        ports, _ = origins(stack, Echo, "A")
        address = f"127.0.0.1:{ports[0]}"
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    map $http_upgrade $connection_upgrade {{ default upgrade; '' close; }}
    upstream sockets {{ server {address} max_conns=1; keepalive 2; }}
    server {{
        listen 127.0.0.1:{port}; root html;
        location /quick/ {{
            proxy_pass http://{address}/;
            proxy_http_version 1.1;
            proxy_set_header Upgrade websocket;
            proxy_set_header Connection upgrade;
            proxy_read_timeout 450ms;
        }}
        location /warm {{ proxy_pass http://sockets/plain; proxy_http_version 1.1; proxy_set_header Connection ""; }}
        location /plain {{ proxy_pass http://{address}; }}
        location /ws/ {{
            proxy_pass http://sockets/;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
        }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        options = ["-g", "daemon off;"] if name == "nginx" else []
        daemon = stack.enter_context(running(args + options, port, name))
        key = base64.b64encode(os.urandom(16)).decode()
        headers = {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Key": key,
                   "Sec-WebSocket-Version": "13", "Sec-WebSocket-Protocol": "chat"}
        for url, status, body in [("/plain", 200, b"plain"), ("/ws/reject", 403, b"denied")]:
            with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
                client.request("GET", url, headers=headers)
                response = client.getresponse()
                assert (response.status, response.read()) == (status, body), (name, url)
        def handshake(client, stream, path):
            fields = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
            client.sendall(f"GET {path} HTTP/1.1\r\nHost: local.test\r\n{fields}\r\n".encode())
            assert stream.readline().startswith(b"HTTP/1.1 101 "), name
            result = parse_headers(stream)
            assert result["Sec-WebSocket-Accept"] == accept(key) and result["Sec-WebSocket-Protocol"] == "chat"
            assert result["Connection"].lower() == "upgrade" and result["Upgrade"].lower() == "websocket"
            assert read_frame(stream) == (1, True, b"welcome")
            return result["X-Origin-Port"]

        with socket.create_connection(("127.0.0.1", port), timeout=4) as client, client.makefile("rb") as stream:
            start = time.monotonic()
            handshake(client, stream, "/quick/idle")
            assert stream.read(1) == b""
            elapsed = time.monotonic() - start
            assert 0.25 <= elapsed < 2.5, (name, elapsed)

        with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as warm:
            warm.request("GET", "/warm")
            response = warm.getresponse()
            assert response.status == 200 and response.read() == b"plain"
            reused = response.getheader("X-Origin-Port")
        with socket.create_connection(("127.0.0.1", port), timeout=4) as client, client.makefile("rb") as stream:
            assert handshake(client, stream, "/ws/echo") == reused, (name, "failed to upgrade cached origin socket")
            with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as second:
                second.request("GET", "/ws/reject", headers=headers)
                response = second.getresponse()
                assert response.status == 502, (name, "upgraded origin slot released early", response.status)
                response.read()
            frames = [(1, False, b"frag"), (9, True, b"ping"), (0, True, b"ments"),
                      (2, True, bytes(range(256)) * 300)]
            for op, fin, data in frames:
                client.sendall(frame(op, data, masked=True, final=fin))
                assert read_frame(stream) == (10 if op == 9 else op, fin, data)
            subprocess.run([*args, "-s", "quit"], check=True, capture_output=True, timeout=3)
            assert daemon.poll() is None
            data = struct.pack("!H", 1000)
            client.sendall(frame(8, data, masked=True))
            assert read_frame(stream) == (8, True, data)
            assert stream.read(1) == b""
        assert daemon.wait(timeout=5) == 0
        expected = sum(len(frame(10 if op == 9 else op, payload, final=fin)) for op, fin, payload in frames)
        expected += len(frame(1, b"welcome")) + len(frame(8, data))
        lines = (base / "logs/access.log").read_bytes().splitlines()
        assert sum(f'"GET /ws/echo HTTP/1.1" 101 {expected} '.encode() in line for line in lines) == 1, (name, lines)
        print(f"{name}: verified 101, frames in both directions, HTTP fallback, peer cap, {elapsed:.3f}s idle close, quit and {expected} logged bytes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
