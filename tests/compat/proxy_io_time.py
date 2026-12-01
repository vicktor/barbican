"""Measure upstream inactivity intervals at the client and at each origin."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection, IncompleteRead
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import socket
import tempfile
import time

from proxy_retries import origins
from static_http import running


class Paced(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            pass  # The proxy closed an origin socket after timing out.

    def do_GET(self):
        mode = self.headers["X-Test-Pace"] if self.server.label == "A" else "fast"
        self.server.records.append(self.server.label)
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Origin: " + self.server.label.encode() + b"\r\n\r\n"
        if mode == "chunk-gap":
            head = head.replace(b"Content-Length: 4", b"Transfer-Encoding: chunked")
        try:
            if mode == "late":
                time.sleep(1.0)
            if mode == "long":
                time.sleep(16)
            if mode == "headers":
                for line in head.splitlines(keepends=True):
                    self.wfile.write(line)
                    time.sleep(0.36)
            else:
                self.wfile.write(head)
            for i, byte in enumerate(b"test"):
                if mode == "long-body" and i == 2:
                    time.sleep(16)
                if mode == "body" and i:
                    time.sleep(0.36)
                if mode == "trickle" and i:
                    time.sleep(0.08)
                if mode in ("gap", "chunk-gap") and i == 2:
                    time.sleep(1.1)
                data = bytes([byte])
                self.wfile.write(b"1\r\n" + data + b"\r\n" if mode == "chunk-gap" else data)
            if mode == "chunk-gap":
                self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def log_message(self, *_):
        pass


def exercise(binary, name, slow=False):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-io-time-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        ports, seen = origins(stack, Paced, "AB")
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        a, b = [f"127.0.0.1:{p}" for p in ports]
        config = f"""
events {{}}
http {{
    proxy_read_timeout 650ms;
    upstream pool {{ server {a} max_fails=0; server {b} backup; keepalive 2; }}
    server {{
        listen 127.0.0.1:{port};
        root html;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        location /direct {{ proxy_pass http://{a}; }}
        location /pool {{ proxy_pass http://pool; proxy_next_upstream timeout; }}
        location /short {{ proxy_pass http://pool; proxy_read_timeout 180ms; }}
        location /noretry {{ proxy_pass http://pool; proxy_next_upstream error; }}
        location /stream {{ proxy_buffering off; proxy_read_timeout 25s; proxy_pass http://pool; }}
        location /wide {{ proxy_pass http://pool; proxy_read_timeout 25s; }}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name wide.test;
        root html;
        proxy_read_timeout 2s;
        location /direct {{ proxy_pass http://{a}; }}
    }}
}}
"""
        (base / "site.conf").write_text(config)
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        cases = [
            ("default.test", "/direct", "late", "A", 504),
            ("default.test", "/pool", "late", "AB", 200),
            ("default.test", "/noretry", "late", "A", 504),
            ("wide.test", "/direct", "late", "A", 200),
            ("default.test", "/wide", "late", "A", 200),
            ("default.test", "/pool", "headers", "AB", 200),
            ("default.test", "/pool", "body", "A", 200),
            ("default.test", "/pool", "gap", "A", 200),
            ("default.test", "/pool", "chunk-gap", "A", 200),
            ("default.test", "/short", "trickle", "A", 200),
        ]
        if slow:
            cases.extend([("default.test", "/wide", "long", "A", 200),
                          ("default.test", "/stream", "long-body", "A", 200)])
        for host, path, mode, trace, expected in cases:
            seen.clear()
            with closing(HTTPConnection("127.0.0.1", port, timeout=22)) as conn:
                conn.request("GET", path, headers={"Host": host, "X-Test-Pace": mode})
                response = conn.getresponse()
                incomplete = False
                try:
                    body = response.read()
                except IncompleteRead as err:
                    incomplete = True
                    body = err.partial
                assert response.status == expected, (name, path, mode, response.status)
                assert incomplete == (mode in ("gap", "trickle", "chunk-gap")), (name, path, mode, incomplete)
                if expected == 200:
                    assert response.getheader("X-Origin") == trace[-1]
                    expected_body = {"gap": b"", "trickle": b"", "chunk-gap": b"te"}.get(mode, b"test")
                    assert body == expected_body, (name, mode, body)
                assert seen == list(trace), (name, mode, trace, seen)
        print(f"{name}: checked {len(cases)} pacing and timeout cases.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    parser.add_argument("--long", action="store_true", help="include a response arriving after 16 seconds")
    args = parser.parse_args()
    exercise(args.nginx, "nginx", args.long)
    if args.barbican:
        exercise(args.barbican, "barbican", args.long)
