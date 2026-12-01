"""Compare occupied, idle and cancelled per-client request slots with nginx."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import os
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import PingAckReceived, ResponseReceived
from php_fpm import port
from tls_http import keypair, running


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.arrived.set()
        if self.server.release.wait(8):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def multiplex(tls_port, cert, check_plain):
    ctx = ssl.create_default_context(cafile=str(cert))
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection(("127.0.0.1", tls_port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as conn:
            assert conn.selected_alpn_protocol() == "h2"
            h2 = H2Connection(H2Configuration(client_side=True, header_encoding="utf-8"))
            h2.initiate_connection()

            def request(stream, path):
                h2.send_headers(stream, [(":method", "GET"), (":scheme", "https"),
                                        (":authority", "localhost"), (":path", path)], end_stream=True)
                conn.sendall(h2.data_to_send())
                while True:
                    data = conn.recv(65535)
                    assert data
                    for event in h2.receive_data(data):
                        if isinstance(event, ResponseReceived) and event.stream_id == stream:
                            return int(dict(event.headers)[":status"])

            # Leave stream 1 behind its flow-control window while stream 3 gets a response.
            assert request(1, "/large") == 200
            check_plain()
            assert request(3, "/small") == 503
            h2.reset_stream(1)
            h2.ping(b"resetack")
            conn.sendall(h2.data_to_send())
            while True:
                data = conn.recv(65535)
                assert data
                if any(isinstance(event, PingAckReceived) and event.ping_data == b"resetack"
                       for event in h2.receive_data(data)):
                    break
            assert request(5, "/small") == 200


def exercise(binary, nginx):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        base = Path(tmp)
        http, tls = port(), port()
        (base / "logs").mkdir()
        root = base / "html"
        root.mkdir()
        for filename in ("small", "override", "both", "second-only"):
            (root / filename).write_bytes(b"ok")
        (root / "large").write_bytes(bytes(1024 * 1024))
        cert, key = keypair(base, "localhost")
        backend = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        backend.arrived, backend.release = threading.Event(), threading.Event()
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        stack.callback(backend.shutdown)
        stack.callback(backend.release.set)
        conf = base / "site.conf"
        text = f"""pid logs/server.pid; error_log stderr; events {{}} http {{
            access_log off; root html;
            limit_conn_zone $binary_remote_addr zone=clients:1m;
            limit_conn_zone $binary_remote_addr zone=second:1m;
            limit_conn clients 1;
            server {{ listen 127.0.0.1:{tls} ssl;
                http2 on; ssl_certificate "{cert}"; ssl_certificate_key "{key}";
                server_name localhost;
            }}
            server {{ listen 127.0.0.1:{http}; server_name localhost; set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP;
                location /upload {{ proxy_pass http://127.0.0.1:{backend.server_port}; }}
                location /hold {{ proxy_pass http://127.0.0.1:{backend.server_port}; }}
                location /both {{ limit_conn second 1; limit_conn clients 1; }}
                location /second-only {{ limit_conn second 1; }}
                location /override {{ limit_conn clients 2; }}
                location /generation {{ return 200 initial; }}
            }}
        }}"""
        conf.write_text(text)
        command = [binary, "-p", str(base) + "/", "-c", conf]
        if not nginx:
            for invalid in (
                text.replace("clients 1;", "absent 1;"),
                text.replace("clients 1;", "clients 65536;"),
                text.replace("clients 1;", "clients 0;"),
                text.replace("limit_conn second 1; limit_conn clients 1;", "limit_conn second 1; limit_conn second 2;"),
                text.replace("$binary_remote_addr", "$host"),
                text.replace("clients:1m", "clients:512"),
            ):
                conf.write_text(invalid)
                result = subprocess.run([*command, "-t"], capture_output=True)
                assert result.returncode and b"site.conf" in result.stderr
            conf.write_text(text)
        stack.enter_context(running(command + (["-g", "daemon off;"] if nginx else []), http))

        def get(path, client_ip="192.0.2.1"):
            with closing(HTTPConnection("127.0.0.1", http, timeout=4)) as client:
                client.request("GET", path, headers={"X-Real-IP": client_ip})
                response = client.getresponse()
                return response.status, response.read()

        with closing(HTTPConnection("127.0.0.1", http, timeout=4)) as idle:
            idle.request("GET", "/small", headers={"X-Real-IP": "192.0.2.1"})
            assert idle.getresponse().read() == b"ok" and idle.sock is not None
            assert get("/small") == (200, b"ok")
            with closing(HTTPConnection("127.0.0.1", http, timeout=8)) as held:
                held.request("GET", "/hold", headers={"X-Real-IP": "192.0.2.1"})
                assert backend.arrived.wait(4)
                assert get("/small")[0] == 503
                assert get("/small", "192.0.2.2") == (200, b"ok")
                assert get("/override") == (200, b"ok")
                assert get("/both")[0] == 503
                # Rejecting in the second zone must return the slot taken in the first.
                assert get("/second-only") == (200, b"ok")
                conf.write_text(text.replace("return 200 initial", "return 200 changed"))
                os.kill(int((base / "logs/server.pid").read_text()), signal.SIGHUP)
                deadline = time.monotonic() + 4
                while get("/generation") != (200, b"changed"):
                    assert time.monotonic() < deadline
                    time.sleep(.025)
                assert get("/small")[0] == 503
                backend.release.set()
                assert held.getresponse().read() == b"ok"
            assert get("/small") == (200, b"ok")
            assert get("/both") == (200, b"ok")
        # Both endpoints acknowledge the upload headers before the client sends its body.
        with socket.create_connection(("127.0.0.1", http), timeout=5) as conn:
            conn.sendall(b"POST /upload HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 192.0.2.1\r\n"
                         b"Expect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\n")
            with conn.makefile("rb") as wire:
                assert wire.readline().split()[:2] == [b"HTTP/1.1", b"100"]
                while (line := wire.readline()) != b"\r\n":
                    assert line
                assert get("/small")[0] == 503
                assert get("/small", "192.0.2.2") == (200, b"ok")
                conn.sendall(b"test")
                assert wire.readline().split()[:2] == [b"HTTP/1.1", b"200"]
                assert wire.read().endswith(b"\r\n\r\ntest")
        assert get("/small") == (200, b"ok")

        def check_plain():
            assert get("/small", "127.0.0.1")[0] == 503

        multiplex(tls, cert, check_plain)
        print(f"{binary.name} matched active and idle HTTP/1 requests, scope override, reload, HTTP/2 flow control and stream reset.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, required=True, type=Path)
    args = parser.parse_args()
    exercise(args.nginx, True)
    exercise(args.barbican, False)
