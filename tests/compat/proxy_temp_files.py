"""Measure whether a paused client makes the proxy spill an origin response."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import os
import queue
import re
import socket
import subprocess
import tempfile
import time
import threading

from proxy_buffers import Bulk, check_transfer
from proxy_retries import origins
from static_http import running


def check_config(binary, name, base):
    page = os.sysconf("SC_PAGE_SIZE")
    configs = [
        ("proxy_temp_path scratch;", True), ("proxy_temp_path nested 1 2 3;", True),
        ("proxy_temp_path missing 0;", False), ("proxy_temp_path missing 5 5 1;", False),
        ("proxy_temp_path missing 1 2 3 4;", False),
        ("proxy_temp_path scratch; proxy_temp_path nested;", False),
        ("proxy_temp_path scratch 1; location /x { proxy_temp_path scratch 2; }", False),
        (f"proxy_max_temp_file_size {page};", True), (f"proxy_max_temp_file_size {page - 1};", False),
        ("proxy_buffers 4 64k; proxy_max_temp_file_size 32k;", False),
        ("proxy_buffers 4 64k; proxy_max_temp_file_size 64k;", True),
        ("proxy_buffers 4 64k; location /x { proxy_max_temp_file_size 16k; }", False),
    ]
    for directive, accepted in configs:
        config = base / "check.conf"
        config.write_text("events {} http { server { listen 127.0.0.1:19091; root html; " + directive + " } }")
        result = subprocess.run([binary, "-p", str(base) + "/", "-c", str(config), "-t"],
                                capture_output=True, timeout=5)
        assert (result.returncode == 0) == accepted, (name, directive, result.stderr)
    print(f"{name}: verified {len(configs)} path, layout and file-size declarations.")


def exercise(binary, name, sandbox=False):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-spill-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        check_config(binary, name, base)
        started = queue.Queue()

        class Peer(Bulk):
            disconnected = threading.Event()

            def do_GET(self):
                try:
                    super().do_GET()
                except (ConnectionResetError, BrokenPipeError):
                    self.disconnected.set()

        Peer.started = started
        ports, _ = origins(stack, Peer, "A")
        upstream = f"http://127.0.0.1:{ports[0]}"
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        log = base / "logs/origin.log"
        conf = base / "conf/site.conf"
        conf.parent.mkdir()
        if sandbox:
            for directory in ("scratch", "nested"):
                (base / directory).mkdir(mode=0o700)
        conf.write_text(f"""
error_log logs/origin.log warn;
events {{}}
http {{
    upstream backend {{ server 127.0.0.1:{ports[0]}; }}
    proxy_buffers 4 64k;
    proxy_temp_path scratch;
    server {{
        listen 127.0.0.1:{port} sndbuf=32k; root html;
        location /default {{ proxy_pass {upstream}; }}
        location /disabled {{ proxy_max_temp_file_size 0; proxy_pass {upstream}; }}
        location /small {{ proxy_max_temp_file_size 256k; proxy_pass {upstream}; }}
        location /large {{ proxy_max_temp_file_size 8m; proxy_pass http://backend; }}
        location /sharded {{ error_log logs/sharded.log warn; proxy_temp_path nested 1 2; proxy_pass {upstream}; }}
        location /unbuffered {{ proxy_buffering off; proxy_pass {upstream}; }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", str(conf)]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        if sandbox:
            unsafe = conf.with_name("overlap.conf")
            unsafe.write_text(conf.read_text().replace("proxy_temp_path scratch;", "proxy_temp_path logs;"))
            result = subprocess.run([binary, "-p", str(base) + "/", "-c", unsafe, "-g", "barbican_sandbox on;", "-t"],
                                    capture_output=True, timeout=5)
            assert result.returncode and b"separate sandbox spool directories" in result.stderr, result.stderr
            args += ["-g", "barbican_sandbox on;"]
            subprocess.run([*args, "-t"], check=True, capture_output=True, timeout=5)
        daemon = stack.enter_context(running(args, port, name))
        for url, ahead, spill in [("/default", True, True), ("/disabled", False, False),
                                  ("/small", False, True), ("/large", True, True),
                                  ("/unbuffered", False, False), ("/sharded", True, True)]:
            target = base / "logs/sharded.log" if url == "/sharded" else log
            offset = target.stat().st_size
            main_offset = log.stat().st_size
            check_transfer(port, started, name, "default.test", url, ahead)
            records = target.read_bytes()[offset:]
            notice = b"buffered to a temporary file"
            assert records.count(notice) == int(spill), (name, url, records)
            if url == "/sharded":
                assert notice not in log.read_bytes()[main_offset:]
                assert re.search(rb"nested/[0-9]/[0-9]{2}/[0-9]{10}", records), (name, records)
                assert not any(p.is_file() for p in (base / "nested").rglob("*"))
            elif spill:
                assert b"scratch/" in records, (name, url, records)
            assert not list((base / "scratch").glob("*")), (name, url)
        # Abandon a blocked, spilling response and immediately make a fresh request.
        with socket.socket() as abandoned:
            abandoned.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
            abandoned.connect(("127.0.0.1", port))
            offset = log.stat().st_size
            abandoned.sendall(b"GET /small HTTP/1.1\r\nHost: default.test\r\n\r\n")
            done = started.get(timeout=3)
            deadline = time.monotonic() + 3
            while notice not in log.read_bytes()[offset:]:
                assert time.monotonic() < deadline, name
                time.sleep(0.01)
            assert not done.is_set()
        assert Peer.disconnected.wait(3), (name, "origin still open after client close")

        def graceful_quit():
            subprocess.run([binary, "-p", str(base) + "/", "-c", str(conf), "-s", "quit"],
                           check=True, capture_output=True, timeout=3)
            assert daemon.poll() is None, (name, "quit abandoned an active download")

        check_transfer(port, started, name, "default.test", "/large", True, paused=graceful_quit)
        assert daemon.wait(timeout=5) == 0
        assert not any(p.is_file() for p in (base / "scratch").rglob("*"))
        print(f"{name}: verified six spill policies, origin cancellation and graceful quit during disk-backed delivery.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    parser.add_argument("--sandbox", action="store_true")
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican", args.sandbox)
