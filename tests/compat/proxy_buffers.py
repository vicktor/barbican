"""Measure upstream read-ahead while a downstream client leaves its TCP window full."""
import argparse
from contextlib import ExitStack
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import os
import queue
import socket
import subprocess
import tempfile
import threading

from proxy_retries import origins
from static_http import running

BLOCK = bytes(range(256)) * 256
BLOCKS = 96


def block(index):
    return index.to_bytes(4, "big") + BLOCK[4:]


class Bulk(BaseHTTPRequestHandler):
    def do_GET(self):
        self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
        self.send_response(200)
        self.send_header("Content-Length", str(BLOCKS * len(BLOCK)))
        self.end_headers()
        done = threading.Event()
        self.started.put(done)
        for i in range(BLOCKS):
            self.wfile.write(block(i))
        done.set()

    def log_message(self, *_):
        pass


def check_transfer(port, started, name, host, url, ahead, paused=None):
    with socket.socket() as client:
        client.settimeout(8)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        client.connect(("127.0.0.1", port))
        client.sendall(f"GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        done = started.get(timeout=3)
        # A small origin send buffer can take several seconds to transfer 6 MiB
        # on a loaded runner. The client stays paused throughout this check.
        finished = done.wait(12 if ahead else 0.6)
        if paused:
            paused()
        response = HTTPResponse(client)
        response.begin()
        assert response.status == 200 and response.length == BLOCKS * len(BLOCK)
        for i in range(BLOCKS):
            assert response.read(len(BLOCK)) == block(i)
        assert done.wait(2)
        assert finished == ahead, (name, host, url, finished)


def check_config(binary, base, name):
    page = os.sysconf("SC_PAGE_SIZE")
    configs = [
        (f"proxy_buffers 3 {page};", True),
        (f"proxy_buffers 2 {page};", False),
        (f"proxy_buffers 4 {page // 2};", False),
        (f"proxy_buffers 5 {page // 2};", True),
        ("proxy_buffers 32 64K;", True), ("proxy_buffers 4 1m;", True),
        ("proxy_buffers 0 64k;", False), ("proxy_buffers 8 0;", False),
        ("proxy_buffers -1 64k;", False), ("proxy_buffers 8 4kb;", False),
        ("proxy_buffers 8;", False), ("proxy_buffers 4 64k; proxy_buffers 8 64k;", False),
        ("proxy_max_temp_file_size 0G;", False), ("proxy_max_temp_file_size 0K;", True),
        ("proxy_max_temp_file_size 0; proxy_max_temp_file_size 0;", False),
    ]
    for directive, valid in configs:
        path = base / "check.conf"
        path.write_text("events {} http { " + directive + " server { listen 127.0.0.1:19091; root html; } }")
        result = subprocess.run([binary, "-t", "-p", str(base) + "/", "-c", str(path)], capture_output=True)
        assert (result.returncode == 0) == valid, (name, directive, result.stderr)
        if not valid:
            assert b"proxy_" in result.stderr, (name, directive, result.stderr)
    print(f"{name}: verified {len(configs)} buffer declarations against expected acceptance.")


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-read-ahead-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        check_config(binary, base, name)
        started = queue.Queue()

        class Peer(Bulk):
            pass

        Peer.started = started
        ports, _ = origins(stack, Peer, "A")
        upstream = f"http://127.0.0.1:{ports[0]}"
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    proxy_buffers 4 64k;
    proxy_max_temp_file_size 0;
    server {{
        listen 127.0.0.1:{port} sndbuf=32k; root html;
        location /inherited {{ proxy_pass {upstream}; }}
        location /big {{ proxy_buffers 128 64k; proxy_pass {upstream}; }}
    }}
    server {{
        listen 127.0.0.1:{port}; root html; server_name large.test;
        proxy_buffers 128 64k;
        location /inherited {{ proxy_pass {upstream}; }}
        location /small {{ proxy_buffers 128 4k; proxy_pass {upstream}; }}
        location /off {{ proxy_buffering off; proxy_pass {upstream}; }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        for host, url, ahead in [("default.test", "/inherited", False), ("default.test", "/big", True),
                                 ("large.test", "/inherited", True), ("large.test", "/small", False),
                                 ("large.test", "/off", False)]:
            check_transfer(port, started, name, host, url, ahead)
        print(f"{name}: verified five read-ahead policies and all 6 MiB per transfer.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
