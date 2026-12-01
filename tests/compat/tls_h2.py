"""Multiplex a static response, a range, a HEAD, a virtual host and a proxy upload over one TLS session."""
import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ResponseReceived, DataReceived, StreamEnded

from tls_http import keypair, running


class Origin(BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def exercise(binary, nginx):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        base = Path(tmp)
        html = base / "html"
        html.mkdir()
        (base / "logs").mkdir()
        data = bytes(range(256)) * 4096
        (html / "file.bin").write_bytes(data)
        cert, key = keypair(base, "server")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        origin = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.shutdown)
        tls = f"listen 127.0.0.1:{port} ssl; root html; ssl_certificate {cert}; ssl_certificate_key {key};"
        config = base / "site.conf"
        config.write_text(f"""pid {base}/daemon.pid; events {{}} http {{ http2 on;
            limit_conn_zone $binary_remote_addr zone=h2clients:1m; limit_conn h2clients 8;
            server {{ {tls} server_name one.test;
                location /echo {{ proxy_pass http://127.0.0.1:{origin.server_port}; }}
            }}
            server {{ {tls} server_name two.test; return 200 two; }}
            server {{ {tls} server_name legacy.test; http2 off; return 200 legacy; }}
        }}""")
        args = [binary, "-p", str(base) + "/", "-c", config]
        stack.enter_context(running(args + (["-g", "daemon off;"] if nginx else []), port))
        ctx = ssl.create_default_context(cafile=str(cert))
        ctx.check_hostname = False
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="legacy.test") as legacy:
                assert legacy.selected_alpn_protocol() == "http/1.1"
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="one.test") as conn:
                assert conn.selected_alpn_protocol() == "h2"
                h2 = H2Connection(H2Configuration(client_side=True, header_encoding="utf-8"))
                h2.initiate_connection()
                def send(stream, method, host, path, extra=(), body=None):
                    headers = [(":method", method), (":scheme", "https"), (":authority", host), (":path", path), *extra]
                    h2.send_headers(stream, headers, end_stream=body is None)
                    if body is not None:
                        h2.send_data(stream, body, end_stream=True)
                def receive(n):
                    ended = set()
                    statuses, bodies = {}, {}
                    conn.sendall(h2.data_to_send())
                    while len(ended) < n:
                        chunk = conn.recv(65535)
                        assert chunk, (binary, statuses, ended)
                        for event in h2.receive_data(chunk):
                            if isinstance(event, ResponseReceived):
                                headers = dict(event.headers)
                                assert "connection" not in headers and "transfer-encoding" not in headers
                                statuses[event.stream_id] = (int(headers[":status"]), headers)
                            elif isinstance(event, DataReceived):
                                bodies.setdefault(event.stream_id, bytearray()).extend(event.data)
                                h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                            elif isinstance(event, StreamEnded):
                                ended.add(event.stream_id)
                        conn.sendall(h2.data_to_send())
                    return statuses, bodies
                send(1, "GET", "one.test", "/file.bin", [("range", "bytes=4-9")])
                send(3, "HEAD", "one.test", "/file.bin")
                send(5, "GET", "two.test", "/")
                send(7, "POST", "one.test", "/echo", body=b"payload without content-length")
                statuses, bodies = receive(4)
                assert [statuses[i][0] for i in (1, 3, 5, 7)] == [206, 200, 200, 200], statuses
                assert bodies[1] == data[4:10] and not bodies.get(3) and bodies[5] == b"two"
                assert bodies[7] == b"payload without content-length"
                send(9, "GET", "one.test", "/file.bin", [("if-none-match", statuses[3][1]["etag"])])
                result, _ = receive(1)
                assert result[9][0] == 304
        # libcurl completes active streams after a graceful HTTP/2 GOAWAY.
        # Its rate limit keeps the download in progress while the daemon reloads.
        curl = ["curl", "--silent", "--show-error", "--fail", "--http2", "--noproxy", "*",
                "--limit-rate", "384k", "--insecure", "--resolve", f"one.test:{port}:127.0.0.1",
                "--write-out", "%{http_version}", f"https://one.test:{port}/file.bin"]
        with subprocess.Popen(curl, bufsize=0, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as download:
            prefix = download.stdout.read(1024)
            assert prefix == data[:1024] and download.poll() is None
            os.kill(int((base / "daemon.pid").read_text()), signal.SIGHUP)
            rest, error = download.communicate(timeout=15)
            assert download.returncode == 0 and prefix + rest == data + b"2", (binary, error, len(rest))
        deadline = time.monotonic() + 3
        while '"GET /file.bin HTTP/2.0" 200 1048576' not in (base / "logs/access.log").read_text():
            if time.monotonic() > deadline:
                raise TimeoutError("missing completed HTTP/2 transfer in combined log")
            time.sleep(.02)
    print(f"{binary.name} negotiated h2, multiplexed four streams, returned 304 and completed a TLS download across reload.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", required=True, type=Path)
    args = parser.parse_args()
    exercise(args.nginx, True)
    exercise(args.barbican, False)
