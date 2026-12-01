"""Hold back an origin suffix and observe when the client receives its prefix."""
import argparse
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import queue
import socket
import tempfile
import threading

from proxy_retries import origins
from static_http import running

SUFFIX = b"end"
LARGE_SUFFIX = bytes(range(256)) * 8192


class Gated(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        prefix = b"x" * int(self.headers["X-Test-Size"])
        self.send_response(200)
        suffix = LARGE_SUFFIX if self.headers.get("X-Test-Large") else SUFFIX
        framing = self.headers.get("X-Test-Framing", "fixed")
        if framing == "fixed":
            self.send_header("Content-Length", str(len(prefix) + len(suffix)))
        elif framing == "chunked":
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Connection", "close")
            self.close_connection = True
        accel = self.headers.get("X-Test-Accel")
        if accel:
            self.send_header("X-Accel-Buffering", accel)
        self.end_headers()
        def write(data):
            if framing == "chunked":
                self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
            else:
                self.wfile.write(data)

        write(prefix)
        self.wfile.flush()
        release = threading.Event()
        self.gates.put(release)
        if release.wait(5):
            write(suffix)
            if framing == "chunked":
                self.wfile.write(b"0\r\n\r\n")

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
    proxy_http_version 1.1;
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
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
        cases = [
            ("default.test", "/inherited", 8, "", False, "fixed"),
            ("default.test", "/off", 8, "", True, "fixed"),
            ("stream.test", "/inherited", 8, "", True, "fixed"),
            ("stream.test", "/on", 8, "", False, "fixed"),
            ("default.test", "/inherited", 8, "no", True, "fixed"),
            ("stream.test", "/inherited", 8, "yes", False, "fixed"),
            ("default.test", "/inherited", 65536, "", True, "fixed"),
        ]
        for framing in ("chunked", "close"):
            cases.extend([("default.test", "/off", 8, "", True, framing),
                          ("default.test", "/inherited", 65536, "", True, framing)])
        for host, url, size, accel, early, framing in cases:
            headers = {"Host": host, "X-Test-Size": str(size), "X-Test-Framing": framing}
            if accel:
                headers["X-Test-Accel"] = accel
            large = size == 65536 or url == "/off"
            if large:
                headers["X-Test-Large"] = "1"
            with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
                client.request("GET", url, headers=headers)
                release = gates.get(timeout=3)

                def first_byte():
                    response = client.getresponse()
                    return response, response.read(1)

                first = pool.submit(first_byte)
                try:
                    done, _ = wait([first], timeout=2 if early else 0.25)
                    assert bool(done) == early, (name, host, url, size, accel, framing)
                finally:
                    release.set()
                response, byte = first.result(timeout=3)
                assert response.status == 200 and response.getheader("X-Accel-Buffering") is None, (name, url, framing, response.status)
                assert byte + response.read() == b"x" * size + (LARGE_SUFFIX if large else SUFFIX)
        print(f"{name}: verified prefix timing and complete bodies in {len(cases)} cases, including 2 MiB suffixes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
