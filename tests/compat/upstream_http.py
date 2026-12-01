"""Observe weighted upstream selection and standby behavior using local HTTP origins."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import queue
import socket
import tempfile
import threading

from static_http import running


class Peer(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.server.label.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Upstream-Host", self.headers["Host"])
        self.end_headers()
        if "/hold?" in self.path:
            self.wfile.flush()
            gate = threading.Event()
            self.server.holds.put((self.server.label, gate))
            if not gate.wait(8):
                return
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def origin(stack, label):
    server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Peer))
    server.label = label
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
    thread.start()
    stack.callback(thread.join)
    stack.callback(server.shutdown)
    return server


def live_load(port, holds, get):
    def hold(stack, pool, expected, number):
        conn = stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=4)))
        conn.request("GET", f"/{pool}/hold?i={number}")
        label, gate = holds.get(timeout=3)
        stack.callback(gate.set)
        assert label == expected, (pool, number, label, expected)
        return conn, gate

    with ExitStack() as active:
        waiting = [hold(active, "least", label, i) for i, label in enumerate("ABAA")]
        # At loads 3:1 both normalized loads are equal. Release B alone.
        conn, gate = waiting[1]
        gate.set()
        assert conn.getresponse().read() == b"B"
        assert get("/least/probe", "least") == "B"
        assert get("/least/probe", "least") == "B"
        for i in [0, 2, 3]:
            conn, gate = waiting[i]
            gate.set()
            assert conn.getresponse().read() == b"A"
    for pool in ["limited", "limited_rr"]:
        with ExitStack() as active:
            waiting = [hold(active, pool, label, i) for i, label in enumerate("ABC")]
            with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as probe:
                probe.request("GET", f"/{pool}/full")
                response = probe.getresponse()
                assert response.status == 502
                response.read()
            conn, gate = waiting[0]
            gate.set()
            assert conn.getresponse().read() == b"A"
            assert get(f"/{pool}/free", pool) == "A"
            for conn, gate in waiting[1:]:
                gate.set()
                assert conn.getresponse().read() in (b"B", b"C")


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-upstream-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        first, second, standby, disabled = [origin(stack, label) for label in "ABCD"]
        holds = queue.Queue()
        for peer in [first, second, standby, disabled]:
            peer.holds = holds
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    upstream least {{
        least_conn;
        server 127.0.0.1:{first.server_port} weight=3;
        server 127.0.0.1:{second.server_port};
    }}
    upstream limited {{
        least_conn;
        server 127.0.0.1:{first.server_port} max_conns=1;
        server 127.0.0.1:{second.server_port} max_conns=1;
        server 127.0.0.1:{standby.server_port} backup max_conns=1;
    }}
    upstream limited_rr {{
        server 127.0.0.1:{first.server_port} max_conns=1;
        server 127.0.0.1:{second.server_port} max_conns=1;
        server 127.0.0.1:{standby.server_port} backup max_conns=1;
    }}
    upstream app {{
        server 127.0.0.1:{first.server_port} weight=3;
        server 127.0.0.1:{second.server_port} weight=1;
        server 127.0.0.1:{disabled.server_port} down;
    }}
    upstream failover {{
        server 127.0.0.1:{first.server_port};
        server 127.0.0.1:{standby.server_port} backup;
    }}
    server {{
        listen 127.0.0.1:{port};
        root html;
        location /least/ {{ proxy_pass http://least; }}
        location /limited/ {{ proxy_pass http://limited; }}
        location /limited_rr/ {{ proxy_pass http://limited_rr; }}
        location /a {{ proxy_pass http://app; }}
        location /b {{ proxy_pass http://app; }}
        location /availability {{ proxy_pass http://failover; }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        client = stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=4)))

        def get(path, pool):
            client.request("GET", path)
            response = client.getresponse()
            body = response.read()
            assert response.status == 200 and response.getheader("X-Upstream-Host") == pool, (path, response.status, body)
            return body.decode()

        live_load(port, holds, get)
        selected = "".join(get("/a" if i % 2 == 0 else "/b", "app") for i in range(12))
        assert selected == "AABA" * 3, (name, selected)
        assert get("/availability", "failover") == "A"
        first.shutdown()
        first.server_close()
        assert get("/availability", "failover") == "C"
        assert get("/availability", "failover") == "C"
        print(f"{name}: 12 requests selected {selected}; standby served both requests after primary shutdown. Held least_conn requests selected ABAA; capped peers selected ABC, 502 when full, then A.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", type=Path)
    arguments = parser.parse_args()
    exercise(arguments.nginx, "nginx")
    if arguments.barbican is not None:
        exercise(arguments.barbican, "barbican")
