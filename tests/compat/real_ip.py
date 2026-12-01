"""Observe the effective client and the original TCP peer at the origin and in combined logs."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import socket
import tempfile
import time

from proxy_retries import origins
from static_http import running


class Observer(BaseHTTPRequestHandler):
    def do_GET(self):
        data = (self.headers["X-Client"] + "/" + self.headers["X-Peer"]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def exercise(binary, name):
    peer = "127.0.0.1"
    client = "192.0.2.7"
    proxy = "198.51.100.11"
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-realip-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        ports, _ = origins(stack, Observer, "A")
        with socket.socket() as reserve:
            reserve.bind((peer, 0))
            port = reserve.getsockname()[1]
        upstream = f"proxy_pass http://127.0.0.1:{ports[0]};"
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    root html;
    access_log logs/observed combined;
    real_ip_recursive on;
    proxy_set_header X-Client $remote_addr;
    proxy_set_header X-Peer $realip_remote_addr;
    server {{
        listen 127.0.0.1:{port}; server_name local;
        location /proxied {{ {upstream} }}
        location /foreign {{ set_real_ip_from 192.0.2.0/24; {upstream} }}
        location /custom {{
            set_real_ip_from 127.0.0.0/8; real_ip_header X-Hop;
            {upstream}
        }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name trusted;
        set_real_ip_from 127.0.0.1; set_real_ip_from 198.51.100.0/24;
        location /proxied {{ {upstream} }}
        location /custom {{ real_ip_header X-Hop; {upstream} }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name forwarded;
        real_ip_header X-Forwarded-For;
        set_real_ip_from 127.0.0.1; set_real_ip_from 198.51.100.0/24;
        set_real_ip_from 2001:db8:1::/48;
        location /proxied {{ {upstream} }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name last;
        real_ip_header X-Forwarded-For; real_ip_recursive off;
        set_real_ip_from 127.0.0.1;
        location /proxied {{ {upstream} }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        stack.enter_context(running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name))
        chain = f"{client}, {proxy}"
        cases = [
            ("local", "/proxied", [("X-Real-IP", client)], peer),
            ("local", "/foreign", [("X-Real-IP", client)], peer),
            ("local", "/custom", [("X-Hop", client)], client),
            ("trusted", "/proxied", [("X-Real-IP", client + ":8443")], client),
            ("trusted", "/proxied", [], peer),
            ("trusted", "/custom", [("X-Real-IP", client), ("X-Hop", proxy)], client),
            ("trusted", "/custom", [("X-Hop", "[2001:db8::17]:443")], "2001:db8::17"),
            ("trusted", "/proxied", [("X-Real-IP", "invalid")], peer),
            ("forwarded", "/proxied", [("X-Forwarded-For", chain)], client),
            ("forwarded", "/proxied", [("X-Forwarded-For", client), ("X-Forwarded-For", proxy)], client),
            ("forwarded", "/proxied", [("X-Forwarded-For", f"invalid, {proxy}")], proxy),
            ("forwarded", "/proxied", [("X-Forwarded-For", f"{client}, 203.0.113.8")], "203.0.113.8"),
            ("forwarded", "/proxied", [("X-Forwarded-For", f"{client}, 2001:db8:1::f")], client),
            ("forwarded", "/proxied", [("X-Forwarded-For", f"{client}, 2001:db8:2::f")], "2001:db8:2::f"),
            ("last", "/proxied", [("X-Forwarded-For", chain)], proxy),
            ("trusted", "/index.html", [("X-Real-IP", client)], client),
        ]
        expected_log = {}
        with closing(HTTPConnection(peer, port, timeout=4)) as conn:
            for i, (host, path, headers, expected) in enumerate(cases):
                target = f"{path}?case={i}"
                conn.putrequest("GET", target, skip_host=True)
                conn.putheader("Host", host)
                for key, value in headers:
                    conn.putheader(key, value)
                conn.endheaders()
                response = conn.getresponse()
                body = response.read()
                wanted = b"ready" if path == "/index.html" else f"{expected}/{peer}".encode()
                assert (response.status, body) == (200, wanted), (name, i, body, wanted)
                expected_log[target] = expected
        deadline = time.monotonic() + 3
        while True:
            observed = {}
            for line in (base / "logs/observed").read_text().splitlines():
                words = line.split()
                if len(words) > 6 and words[6] in expected_log:
                    observed[words[6]] = words[0]
            if observed == expected_log:
                break
            assert time.monotonic() < deadline, (name, observed, expected_log)
            time.sleep(0.02)
        print(f"{name}: verified {len(cases)} client identities, original peers and matching access log addresses.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
