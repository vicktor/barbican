"""Measure connect timeouts inside an isolated test network with 192.0.2.2 unassigned."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from pathlib import Path
import socket
import tempfile
import time

from static_http import running
from upstream_http import origin


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-connect-time-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        live = origin(stack, "B")
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        cases = [
            ("default.test", "/first", 504, 0.1), ("wide.test", "/first", 504, 0.6),
            ("wide.test", "/local", 504, 0.1), ("default.test", "/fallback", 200, 0.1),
            ("default.test", "/no-timeout-retry", 504, 0.1), ("default.test", "/live", 200, 0),
        ]
        config = f"""
events {{}}
http {{
    proxy_connect_timeout 100ms;
    upstream pool {{ server 192.0.2.2:8080 max_fails=0; server 127.0.0.1:{live.server_port} backup; }}
    server {{
        listen 127.0.0.1:{port}; root html;
        location /first {{ proxy_pass http://192.0.2.2:8080; }}
        location /fallback {{ proxy_pass http://pool; proxy_next_upstream timeout; }}
        location /no-timeout-retry {{ proxy_pass http://pool; proxy_next_upstream error; }}
        location /live {{ proxy_pass http://127.0.0.1:{live.server_port}; }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name wide.test; root html;
        proxy_connect_timeout 600ms;
        location /first {{ proxy_pass http://192.0.2.2:8080; }}
        location /local {{ proxy_connect_timeout 100ms; proxy_pass http://192.0.2.2:8080; }}
    }}
}}
"""
        (base / "site.conf").write_text(config)
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        conn = stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=3)))
        delays = []
        for host, url, expected, interval in cases:
            start = time.monotonic()
            conn.request("GET", url, headers={"Host": host})
            response = conn.getresponse()
            body = response.read()
            delay = time.monotonic() - start
            assert response.status == expected, (name, host, url, response.status, delay)
            if expected == 200:
                assert body == b"B"
            assert interval - 0.025 <= delay <= interval + 0.4, (name, url, interval, delay)
            delays.append(round(1000 * delay))
        print(f"{name}: verified six connect and failover cases, elapsed milliseconds {delays}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
