"""Measure blocked origin writes with bounded TCP buffers and fixed-length uploads."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import queue
import socket
import tempfile
import threading
import time

from static_http import running

BODY = bytes(range(256)) * 3840


class Receiver(ThreadingHTTPServer):
    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        super().server_bind()


class Upload(BaseHTTPRequestHandler):
    def do_PUT(self):
        size = int(self.headers["Content-Length"])
        if self.path == "/paced":
            data = bytearray()
            while len(data) < size:
                part = self.rfile.read(min(128 * 1024, size - len(data)))
                if not part:
                    break
                data.extend(part)
                if size - len(data) > 128 * 1024:
                    time.sleep(0.35)
        else:
            if self.server.label == "A":
                time.sleep(0.7)
            data = self.rfile.read(size)
        correct = data == BODY[:len(data)]
        self.server.records.put((self.server.label, len(data), correct))
        if len(data) == len(BODY):
            try:
                self.send_response(200)
                self.send_header("Content-Length", "1")
                self.end_headers()
                self.wfile.write(self.server.label.encode())
            except (BrokenPipeError, ConnectionResetError):
                pass

    do_POST = do_PUT

    def log_message(self, *_):
        pass


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-send-time-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        records = queue.Queue()
        ports = []
        for label in "AB":
            server = stack.enter_context(Receiver(("127.0.0.1", 0), Upload))
            server.label, server.records = label, records
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            ports.append(server.server_port)
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        a, b = [f"127.0.0.1:{p}" for p in ports]
        config = f"""
events {{}}
http {{
    proxy_send_timeout 160ms;
    proxy_read_timeout 4s;
    upstream pool {{ server {a} max_fails=0; server {b} backup; }}
    server {{
        listen 127.0.0.1:{port}; root html;
        location /single {{ proxy_pass http://{a}; }}
        location /paced {{ proxy_send_timeout 750ms; proxy_read_timeout 180ms; proxy_pass http://{a}; }}
        location /retry {{ proxy_pass http://pool; proxy_next_upstream timeout; }}
        location /replay {{ proxy_pass http://pool; proxy_next_upstream timeout non_idempotent; }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name wide.test; root html;
        proxy_send_timeout 4s;
        location /single {{ proxy_pass http://{a}; }}
        location /short {{ proxy_send_timeout 160ms; proxy_pass http://{a}; }}
    }}
}}
"""
        (base / "site.conf").write_text(config)
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        conn = stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=7)))
        for host, url, method, status, peers, final in [
            ("default.test", "/single", "PUT", 504, "A", None),
            ("wide.test", "/single", "PUT", 200, "A", "A"),
            ("wide.test", "/short", "PUT", 504, "A", None),
            ("default.test", "/retry", "PUT", 200, "AB", "B"),
            ("default.test", "/retry", "POST", 504, "A", None),
            ("default.test", "/replay", "POST", 200, "AB", "B"),
            ("default.test", "/paced", "PUT", 200, "A", "A"),
        ]:
            start = time.monotonic()
            conn.request(method, url, body=BODY, headers={"Host": host})
            response = conn.getresponse()
            body = response.read()
            assert response.status == status, (name, host, url, response.status, status)
            if url == "/paced":
                assert time.monotonic() - start > 1.5
            if final:
                assert body == final.encode(), (name, host, url, method, final, body[:100])
            traces = sorted(records.get(timeout=5) for _ in peers)
            assert [r[0] for r in traces] == list(peers)
            for label, size, correct in traces:
                assert correct and (size == len(BODY) if label == final else size < len(BODY)), (name, url, traces)
        print(f"{name}: verified seven blocked and paced upload cases and complete {len(BODY)}-byte retries.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
