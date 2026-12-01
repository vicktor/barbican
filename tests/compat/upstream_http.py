"""Observe weighted upstream selection and standby behavior using local HTTP origins."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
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


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-upstream-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        first, second, standby, disabled = [origin(stack, label) for label in "ABCD"]
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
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

        selected = "".join(get("/a" if i % 2 == 0 else "/b", "app") for i in range(12))
        assert selected == "AABA" * 3, (name, selected)
        assert get("/availability", "failover") == "A"
        first.shutdown()
        first.server_close()
        assert get("/availability", "failover") == "C"
        assert get("/availability", "failover") == "C"
        print(f"{name}: 12 requests selected {selected}; standby served both requests after primary shutdown.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", type=Path)
    arguments = parser.parse_args()
    exercise(arguments.nginx, "nginx")
    if arguments.barbican is not None:
        exercise(arguments.barbican, "barbican")
