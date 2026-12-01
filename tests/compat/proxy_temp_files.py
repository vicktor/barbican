"""Measure whether a paused client makes the proxy spill an origin response."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import queue
import socket
import tempfile

from proxy_buffers import Bulk, check_transfer
from proxy_retries import origins
from static_http import running


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-spill-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        started = queue.Queue()

        class Peer(Bulk):
            pass

        Peer.started = started
        ports, _ = origins(stack, Peer, "A")
        upstream = f"http://127.0.0.1:{ports[0]}"
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        log = base / "logs/origin.log"
        (base / "site.conf").write_text(f"""
error_log logs/origin.log warn;
events {{}}
http {{
    proxy_buffers 4 64k;
    proxy_temp_path scratch;
    server {{
        listen 127.0.0.1:{port} sndbuf=32k; root html;
        location /default {{ proxy_pass {upstream}; }}
        location /disabled {{ proxy_max_temp_file_size 0; proxy_pass {upstream}; }}
        location /small {{ proxy_max_temp_file_size 256k; proxy_pass {upstream}; }}
        location /large {{ proxy_max_temp_file_size 8m; proxy_pass {upstream}; }}
        location /unbuffered {{ proxy_buffering off; proxy_pass {upstream}; }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        for url, ahead, spill in [("/default", True, True), ("/disabled", False, False),
                                  ("/small", False, True), ("/large", True, True),
                                  ("/unbuffered", False, False)]:
            offset = log.stat().st_size
            check_transfer(port, started, name, "default.test", url, ahead)
            records = log.read_bytes()[offset:]
            notice = b"buffered to a temporary file"
            assert records.count(notice) == int(spill), (name, url, records)
            if spill:
                assert b"scratch/" in records, (name, url, records)
            assert not list((base / "scratch").glob("*")), (name, url)
        print(f"{name}: verified file use, read-ahead and complete downloads in five spill policies.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
