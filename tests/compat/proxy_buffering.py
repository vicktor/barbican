"""Hold back an origin suffix and observe when the client receives its prefix."""
import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import queue
import select
import socket
import tempfile
import threading
import time

from proxy_retries import origins
from static_http import running

SUFFIX = b"end"


class Gated(BaseHTTPRequestHandler):
    def do_GET(self):
        prefix = b"x" * int(self.headers["X-Test-Size"])
        self.send_response(200)
        self.send_header("Content-Length", str(len(prefix) + len(SUFFIX)))
        accel = self.headers.get("X-Test-Accel")
        if accel:
            self.send_header("X-Accel-Buffering", accel)
        self.end_headers()
        self.wfile.write(prefix)
        self.wfile.flush()
        release = threading.Event()
        self.gates.put(release)
        if release.wait(5):
            self.wfile.write(SUFFIX)

    def log_message(self, *_):
        pass


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-proxy-buffers-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        gates = queue.Queue()

        class Peer(Gated):
            pass

        Peer.gates = gates
        ports, _ = origins(stack, Peer, "A")
        upstream = f"http://127.0.0.1:{ports[0]}"
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    proxy_buffering on;
    server {{
        listen 127.0.0.1:{port}; root html;
        location /inherited {{ proxy_pass {upstream}; }}
        location /off {{ proxy_buffering off; proxy_pass {upstream}; }}
    }}
    server {{
        listen 127.0.0.1:{port}; root html; server_name stream.test;
        proxy_buffering off;
        location /inherited {{ proxy_pass {upstream}; }}
        location /on {{ proxy_buffering on; proxy_pass {upstream}; }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        for host, url, size, accel, early in [
            ("default.test", "/inherited", 8, "", False),
            ("default.test", "/off", 8, "", True),
            ("stream.test", "/inherited", 8, "", True),
            ("stream.test", "/on", 8, "", False),
            ("default.test", "/inherited", 8, "no", True),
            ("stream.test", "/inherited", 8, "yes", False),
            ("default.test", "/inherited", 65536, "", True),
        ]:
            with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
                header = f"X-Test-Accel: {accel}\r\n" if accel else ""
                client.sendall((f"GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
                                f"X-Test-Size: {size}\r\n{header}\r\n").encode())
                release = gates.get(timeout=3)
                wire = bytearray()
                deadline = time.monotonic() + (2 if early else 0.25)
                try:
                    while (remaining := deadline - time.monotonic()) > 0:
                        if not select.select([client], [], [], remaining)[0]:
                            break
                        data = client.recv(65536)
                        if not data:
                            break
                        wire.extend(data)
                        if wire.partition(b"\r\n\r\n")[2]:
                            break
                    prefix = wire.partition(b"\r\n\r\n")[2]
                    assert bool(prefix) == early and prefix == b"x" * len(prefix), (
                        name, host, url, size, accel, len(prefix))
                finally:
                    release.set()
                while data := client.recv(65536):
                    wire.extend(data)
                head, delim, body = wire.partition(b"\r\n\r\n")
                assert head.startswith(b"HTTP/1.1 200 ") and delim and b"x-accel-buffering:" not in head.lower()
                assert body == b"x" * size + SUFFIX
        print(f"{name}: verified prefix delivery and complete bodies across seven buffering policies and sizes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
