"""Observe the elapsed-time budget for starting another upstream attempt."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from proxy_retries import origins
from static_http import running


class Delayed(BaseHTTPRequestHandler):
    def do_GET(self):
        index = ord(self.server.label) - ord("A")
        action = self.headers["X-Test-Actions"].split(",")[index]
        attempt = [self.server.label, time.monotonic(), None]
        self.server.records.append(attempt)
        time.sleep(float(self.headers["X-Test-Delays"].split(",")[index]))
        attempt[2] = time.monotonic()
        if action == "close":
            return
        self.send_response(int(action))
        self.send_header("Content-Length", "1")
        self.end_headers()
        self.wfile.write(self.server.label.encode())

    def log_message(self, *_):
        pass


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-retry-time-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        ports, seen = origins(stack, Delayed, "ABC")
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        cases = [
            # http, server and location limits; the elapsed window never cancels the current attempt.
            ("inherited.test", "", "0.12", "503", "A", 503),
            ("inherited.test", "", "0.12", "200", "A", 200),
            ("inherited.test", "", "0.12", "close", "A", 502),
            ("wide.test", "", "0.12,0", "503,200", "AB", 200),
            ("wide.test", "40ms", "0.12", "503", "A", 503),
            ("inherited.test", "0", "0.12,0.12,0", "503,503,200", "ABC", 200),
            ("inherited.test", "2s", "1.2,1.2,0", "503,503,200", "AB", 503),
            ("inherited.test", "1s500ms", "0.08,0.08,0", "503,503,200", "ABC", 200),
        ]
        groups, servers = [], []
        for host, setting in [("inherited.test", ""), ("wide.test", "proxy_next_upstream_timeout 2s;")]:
            locations = []
            for i, (target, local, *_rest) in enumerate(cases):
                if target != host:
                    continue
                peers = " ".join(f"server 127.0.0.1:{p};" for p in ports)
                groups.append(f"upstream g{i} {{ {peers} }}")
                override = f"proxy_next_upstream_timeout {local};" if local else ""
                locations.append(f"location = /{i} {{ {override} proxy_pass http://g{i}; }}")
            servers.append(f"server {{ listen 127.0.0.1:{port}; server_name {host}; root html; "
                           f"{setting} {' '.join(locations)} }}")
        config = "events {} http { proxy_next_upstream error http_503; proxy_next_upstream_timeout 40ms; "
        config += " ".join(groups + servers) + " }"
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        fixture = base / "site.conf"
        for value, valid in [("5", True), ("1s25ms", True), ("1w2d", True), ("1y", False),
                             ("1M", False), ("25ms1s", False), ("9223372036854775808ms", False)]:
            fixture.write_text(config.replace("40ms", value, 1))
            status = subprocess.run([*args, "-t"], capture_output=True, timeout=5)
            assert (status.returncode == 0) == valid, (name, value, status.stderr)
        fixture.write_text(config)
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        conn = stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=8)))
        for i, (host, limit, delays, actions, expected, status) in enumerate(cases):
            seen.clear()
            started = time.monotonic()
            conn.request("GET", f"/{i}", headers={"Host": host, "X-Test-Delays": delays, "X-Test-Actions": actions})
            response = conn.getresponse()
            body = response.read()
            labels = [attempt[0] for attempt in seen]
            times = [(label, round(begin - started, 3), round(end - started, 3) if end else None)
                     for label, begin, end in seen]
            assert (labels, response.status) == (list(expected), status), (name, i, limit, times, response.status)
            if limit == "2s":
                # Both individual waits fit, but the second response crosses the cumulative deadline.
                first, second = seen
                assert first[2] - started < 2 <= second[2] - started, (name, times)
                assert second[2] - second[1] < 2, (name, times)
            if actions.split(",")[len(seen)-1] != "close":
                assert body == expected[-1].encode(), (name, i, body)
        print(f"{name}: verified eight timed attempt sequences and seven duration forms.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
