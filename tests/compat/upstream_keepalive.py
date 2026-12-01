"""Measure origin TCP connection reuse, idle eviction and retirement."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import queue
import socket
import subprocess
import tempfile
import threading
import time

from proxy_retries import origins
from static_http import running


class Persistent(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.token = (self.server.label, self.client_address[1], object())
        self.closed = threading.Event()

    def finish(self):
        try:
            super().finish()
        finally:
            self.closed.set()

    def do_GET(self):
        if self.headers.get("X-Test-Hold") == "yes":
            resume = threading.Event()
            self.holds.put((self.token, self.closed, resume))
            if not resume.wait(4):
                return
        else:
            self.server.records.append((self.token, self.closed))
        body = self.server.label.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        if self.headers.get("X-Test-Close") == "yes":
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

        if self.headers.get("X-Test-Idle-Close") == "yes":
            self.wfile.flush()
            time.sleep(0.10)
            self.close_connection = True

    def log_message(self, *_):
        pass


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-upstream-keepalive-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        holds = queue.Queue()
        class Origin(Persistent):
            pass

        Origin.holds = holds
        ports, records = origins(stack, Origin, "AB")
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        groups, locations = [], []
        for label, count, options in [
            ("plain", 1, ""), ("active", 1, "keepalive 1;"), ("shared", 1, "keepalive 2;"), ("separate", 1, "keepalive 2;"),
            ("small", 2, "keepalive 1;"), ("large", 2, "keepalive 2;"),
            ("quota", 1, "keepalive 1; keepalive_requests 3;"),
            ("idle", 1, "keepalive 1; keepalive_timeout 150ms;"),
            ("age", 1, "keepalive 1; keepalive_time 150ms;")]:
            peers = " ".join(f"server 127.0.0.1:{p};" for p in ports[:count])
            groups.append(f"upstream {label} {{ {peers} {options} }}")
            locations.append(f"location /{label}/ {{ proxy_pass http://{label}; }}")
        locations.append("location /alias/ { proxy_pass http://shared; }")
        (base / "site.conf").write_text(f"events {{}} http {{ {' '.join(groups)} server {{ root html; "
                                        f"listen 127.0.0.1:{port}; proxy_http_version 1.1; "
                                        f'proxy_set_header Connection ""; {" ".join(locations)} }} }}')
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        for options, valid in [("keepalive 0;", False), ("keepalive 2; keepalive 4;", False),
                               ("keepalive 1; keepalive_requests -1;", False),
                               ("keepalive 1; keepalive_time 1s250ms;", True),
                               ("keepalive 1; keepalive_timeout 20ms1s;", False)]:
            (base / "probe.conf").write_text(f"events {{}} http {{ upstream app {{ server 127.0.0.1:{ports[0]}; "
                                           f"{options} }} server {{ listen 127.0.0.1:{port}; root html; }} }}")
            result = subprocess.run([binary, "-t", "-p", str(base) + "/", "-c", "probe.conf"],
                                    capture_output=True, timeout=5)
            assert (result.returncode == 0) == valid, (name, options, result.stderr)
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        conn = stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=4)))

        def get(group, close=False, idle_close=False):
            conn.request("GET", f"/{group}/", headers={"X-Test-Close": "yes" if close else "no",
                                                       "X-Test-Idle-Close": "yes" if idle_close else "no"})
            response = conn.getresponse()
            body = response.read()
            assert response.status == 200 and len(records) == 1, (name, group, response.status, records)
            token, closed = records.pop()
            assert body == token[0].encode()
            return token, closed

        assert get("plain")[0] != get("plain")[0]
        shared, _ = get("shared")
        assert get("alias")[0] == shared
        assert get("separate")[0] != shared
        assert get("alias", close=True)[0] == shared
        assert get("shared")[0] != shared

        stale, closed = get("shared", idle_close=True)
        assert closed.wait(2)
        assert get("shared")[0] != stale

        with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as busy:
            busy.request("GET", "/active/", headers={"X-Test-Hold": "yes"})
            first, _, resume = holds.get(timeout=3)
            try:
                second, second_closed = get("active")
                assert first != second
            finally:
                resume.set()
            assert busy.getresponse().read() == b"A"
            assert second_closed.wait(2)
            assert get("active")[0] == first

        for group, reuse in [("small", False), ("large", True)]:
            tokens = [get(group)[0] for _ in range(6)]
            assert [v[0] for v in tokens] == list("ABABAB")
            assert len(set(tokens)) == (2 if reuse else 6), (name, group, tokens)

        tokens = [get("quota")[0] for _ in range(7)]
        assert tokens[:3] == [tokens[0]] * 3 and tokens[3:6] == [tokens[3]] * 3
        assert len(set(tokens)) == 3, (name, tokens)
        token, closed = get("idle")
        assert closed.wait(2), (name, "idle origin remained open")
        assert get("idle")[0] != token
        token, closed = get("age")
        time.sleep(0.35)
        assert not closed.is_set(), (name, "age retired the connection while idle")
        assert get("age")[0] == token
        assert closed.wait(2)
        assert get("age")[0] != token
        print(f"{name}: verified group reuse, one- and two-slot eviction, origin close, request count, idle and age.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
