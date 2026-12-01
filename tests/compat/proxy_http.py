"""Observe a real HTTP origin behind nginx or Barbican with identical proxy_pass locations."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import queue
import socket
import subprocess
import tempfile
import threading
from pathlib import Path

from static_http import running

BODY = b"from origin\x00\xff"
COOKIES = ["a=1; Path=/", "b=2; Path=/"]


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return "fixture-origin/1"

    def date_time_string(self, timestamp=None):
        return "Wed, 01 Jan 2020 00:00:00 GMT"

    def respond(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length)
        self.server.requests.put((self.command, self.path, self.request_version,
                                  self.headers.get("Host"), self.headers.get("Connection"),
                                  self.headers.get("X-Example"), data))
        if self.path.startswith("/request-headers/"):
            self.server.header_sets.put({key.lower(): self.headers.get_all(key) for key in self.headers.keys()})
        status = 201
        if self.path.startswith("/service/missing"):
            status = 404
        elif self.path.startswith("/service/locked"):
            status = 401
        elif self.path.startswith("/service/gone"):
            status = 410
        redirect = None
        if "?redirect=" in self.path:
            status = 302
            kind = self.path.partition("?redirect=")[2]
            redirect = {"absolute": f"http://{self.headers['Host']}/returns/final?q=1#frag",
                        "relative": "/local/final", "foreign": "https://external.test/item"}[kind]
        self.send_response(status)
        if redirect is not None:
            self.send_header("Location", redirect)
            self.send_header("Refresh", f"2; UrL={redirect}")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="unit"')
            self.send_header("WWW-Authenticate", 'Bearer realm="origin"')
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("X-Origin", "backend")
        self.send_header("X-Pad", "origin-pad")
        self.send_header("X-Public", "ok")
        self.send_header("X-Example", self.headers.get("X-Example", ""))
        for value in COOKIES:
            self.send_header("Set-Cookie", value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(BODY)

    do_GET = do_POST = do_HEAD = respond

    def log_message(self, *_):
        pass


def concurrent_requests(port, backend):
    def one(index):
        marker = str(index)
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request("GET", "/plain/private", headers={"X-Example": marker})
            response = client.getresponse()
            assert response.status == 201 and response.read() == BODY
            assert response.getheader("X-Example") == marker

    with ThreadPoolExecutor(max_workers=8) as clients:
        list(clients.map(one, range(16)))
    observed = [backend.requests.get(timeout=3) for _ in range(16)]
    assert all(r[:2] == ("GET", "/plain/private") for r in observed)
    assert {r[5] for r in observed} == {str(n) for n in range(16)}


def response_headers(client, backend):
    # Local hide and pass arrays replace their respective ancestors independently.
    for path, origin, public, pad, server, origin_date, cookies in [
            ("default", True, True, False, False, False, True),
            ("parent", False, True, True, True, True, True),
            ("hide", True, False, True, True, True, False),
            ("pass", True, True, False, False, False, True)]:
        client.request("GET", f"/headers/{path}")
        response = client.getresponse()
        assert response.status == 201 and response.read() == BODY
        actual = (response.getheader("X-Origin") == "backend", response.getheader("X-Public") == "ok",
                  response.getheader("X-Pad") == "origin-pad", response.getheader("Server") == "fixture-origin/1",
                  response.getheader("Date") == "Wed, 01 Jan 2020 00:00:00 GMT",
                  response.headers.get_all("Set-Cookie") == COOKIES)
        assert actual == (origin, public, pad, server, origin_date, cookies), (path, actual)
        assert backend.requests.get(timeout=3)[1] == f"/headers/{path}"


def request_headers(client, backend, authority, port):
    host = f"FrOnT.Test:{port}"
    sent = {"Host": host, "X-Mode": "client", "X-Remove": "private", "X-Forwarded-For": "192.0.2.1",
            "X-Observed": "input", "X-Pair": "old"}
    for kind in ["inherit", "replace"]:
        path = f"/request-headers/{kind}?q=1"
        client.request("GET", path, headers=sent)
        reply = client.getresponse()
        assert reply.status == 201 and reply.read() == BODY
        actual = backend.header_sets.get(timeout=3)
        assert backend.requests.get(timeout=3)[1] == path
        if kind == "inherit":
            expected = {"host": ["front.test"], "x-mode": ["on"], "x-from": [host], "x-peer": ["127.0.0.1"],
                        "x-origin-host": [authority], "x-forwarded-for": ["192.0.2.1, 127.0.0.1"],
                        "x-copy": ["input"], "x-target": [f"http://front.test{path}"], "x-pair": ["one", "two"]}
            for field in ("x-remove", "connection", "x-missing"):
                assert field not in actual, (field, actual)
        else:
            expected = {"host": [authority], "connection": ["close"], "x-mode": ["child"],
                        "x-remove": ["private"], "x-forwarded-for": ["192.0.2.1"], "x-pair": ["old"]}
            assert "x-from" not in actual
        assert all(actual.get(k) == v for k, v in expected.items()), (kind, actual, expected)


def intercepted_errors(client, backend):
    for path, status, body in [
            ("/errors/intercept", 418, b"local fallback"),
            ("/errors/pass", 404, BODY),
            ("/errors/unmapped", 410, BODY),
            ("/errors/auth", 401, b"local fallback")]:
        client.request("GET", path)
        reply = client.getresponse()
        assert (reply.status, reply.read()) == (status, body), path
        assert (reply.getheader("X-Origin") == "backend") == (body == BODY)
        if status == 401:
            assert reply.headers.get_all("WWW-Authenticate") == ['Basic realm="unit"', 'Bearer realm="origin"'], reply.getheaders()
        backend.requests.get(timeout=3)


def gateway_errors(client):
    for method, path, status, body in [
            ("GET", "/errors/intercept", 502, b"local fallback"),
            ("HEAD", "/errors/pass", 502, b""),
            ("POST", "/errors/pass", 502, b"local fallback"),
            ("POST", "/named-error", 503, b"POST"),
            ("GET", "/cycle", 500, None)]:
        client.request(method, path, body=b"payload" if method == "POST" else None)
        reply = client.getresponse()
        actual = reply.read()
        assert reply.status == status and (actual == body if body is not None else b"500" in actual), (method, path, reply.status, actual)


def proxy_redirects(client, backend, authority, port):
    frontend = f"http://front.test:{port}"
    origin = f"http://{authority}"
    suffix = "final?q=1#frag"
    cases = [
        ("/redirects/Mapped/test", "absolute", frontend + "/redirects/Mapped/" + suffix, "/redirects/Mapped/" + suffix),
        ("/redirects/explicit/test", "absolute", frontend + "/redirects/explicit/" + suffix, "/redirects/explicit/" + suffix),
        ("/redirects/plain/test", "absolute", frontend + "/returns/" + suffix, "/returns/" + suffix),
        ("/redirects/off/test", "absolute", origin + "/returns/" + suffix, origin + "/returns/" + suffix),
        ("/redirects/custom/test", "absolute", "https://public.test/" + suffix, "https://public.test/" + suffix),
        ("/redirects/Mapped/test", "relative", "/local/final", "/local/final"),
        ("/redirects/Mapped/test", "foreign", "https://external.test/item", "https://external.test/item"),
    ]
    for path, kind, location, refresh in cases:
        client.request("GET", f"{path}?redirect={kind}", headers={"Host": "front.test"})
        reply = client.getresponse()
        assert reply.status == 302 and reply.read() == BODY
        assert (reply.getheader("Location"), reply.getheader("Refresh")) == (location, "2; UrL=" + refresh), (path, reply.getheaders())
        backend.requests.get(timeout=3)


def version_scopes(binary, name, base, port, authority, backend):
    fixture = base / "versions.conf"
    fixture.write_text(f"""
events {{}}
http {{
    proxy_http_version 1.1;
    root html;
    server {{
        listen 127.0.0.1:{port};
        location /origin {{ proxy_pass http://{authority}; }}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name legacy.test;
        proxy_http_version 1.0;
        location /origin {{ proxy_pass http://{authority}; }}
    }}
}}
""")
    args = [binary, "-p", str(base) + "/", "-c", fixture.name]
    options = ["-g", "daemon off;"] if name == "nginx" else []
    with running(args + options, port, name), closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
        for host, version in [("main.test", "HTTP/1.1"), ("legacy.test", "HTTP/1.0")]:
            client.request("GET", "/origin", headers={"Host": host})
            reply = client.getresponse()
            assert reply.status == 201 and reply.read() == BODY
            actual = backend.requests.get(timeout=3)
            assert actual[:5] == ("GET", "/origin", version, authority, "close"), actual
    original = fixture.read_text()
    for setting in ["proxy_http_version 2;", "proxy_http_version 1.0; proxy_http_version 1.1;"]:
        fixture.write_text(original.replace("proxy_http_version 1.1;", setting, 1))
        assert subprocess.run([*args, "-t"], timeout=4, capture_output=True).returncode != 0


def exercise(binary, name):
    with tempfile.TemporaryDirectory(prefix="barbican-proxy-") as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Origin) as backend:
        base = Path(tmp)
        (base / "logs").mkdir()
        (base / "html").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        (base / "html/fallback.txt").write_bytes(b"local fallback")
        backend.requests = queue.Queue()
        backend.header_sets = queue.Queue()
        server = threading.Thread(target=backend.serve_forever)
        server.start()
        try:
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                port = reserve.getsockname()[1]
            authority = f"127.0.0.1:{backend.server_port}"
            version_scopes(binary, name, base, port, authority, backend)
            (base / "site.conf").write_text(f"""
events {{}}
http {{
    server {{
        listen 127.0.0.1:{port};
        root html;
        location /redirects/Mapped/ {{ proxy_pass http://{authority}/returns/; }}
        location /redirects/explicit/ {{ proxy_pass http://{authority}/returns/; proxy_redirect default; }}
        location /redirects/plain/ {{ proxy_pass http://{authority}; }}
        location /redirects/off/ {{ proxy_pass http://{authority}/returns/; proxy_redirect off; }}
        location /redirects/custom/ {{
            proxy_redirect http://{authority}/returns/ https://public.test/;
            proxy_redirect http://{authority}/ https://second.test/;
            location /redirects/custom/test {{ proxy_pass http://{authority}; }}
        }}
        location /errors/ {{
            error_page 404 =418 /fallback.txt;
            error_page 401 /fallback.txt;
            error_page 502 /fallback.txt;
            proxy_intercept_errors on;
            location /errors/intercept {{ proxy_pass http://{authority}/service/missing; }}
            location /errors/pass {{ proxy_intercept_errors off; proxy_pass http://{authority}/service/missing; }}
            location /errors/unmapped {{ proxy_pass http://{authority}/service/gone; }}
            location /errors/auth {{ proxy_pass http://{authority}/service/locked; }}
        }}
        location = /named-error {{ error_page 502 = @offline; proxy_pass http://{authority}; }}
        location @offline {{ return 503 $request_method; }}
        location = /cycle {{ recursive_error_pages on; error_page 502 /cycle; proxy_pass http://{authority}; }}
        location /request-headers/ {{
            proxy_set_header Host $host;
            proxy_set_header Connection "";
            proxy_set_header X-Mode on;
            proxy_set_header X-From $http_host;
            proxy_set_header X-Copy $http_x_observed;
            proxy_set_header X-Missing $http_x_absent;
            proxy_set_header X-Peer $remote_addr;
            proxy_set_header X-Origin-Host $proxy_host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Target "$scheme://$host$request_uri";
            proxy_set_header X-Remove "";
            proxy_set_header X-Pair one;
            proxy_set_header X-Pair two;
            location /request-headers/inherit {{ proxy_pass http://{authority}; }}
            location /request-headers/replace {{ proxy_set_header X-Mode child; proxy_pass http://{authority}; }}
        }}
        location = /headers/default {{ proxy_pass http://{authority}; }}
        location /headers/ {{
            proxy_hide_header X-Origin;
            proxy_pass_header X-Pad;
            proxy_pass_header Server;
            proxy_pass_header Date;
            location = /headers/parent {{ proxy_pass http://{authority}; }}
            location = /headers/hide {{
                proxy_hide_header X-Public;
                proxy_hide_header Set-Cookie;
                proxy_pass http://{authority};
            }}
            location = /headers/pass {{ proxy_pass_header X-Origin; proxy_pass http://{authority}; }}
        }}
        location /modern/ {{
            proxy_http_version 1.1;
            location /modern/inherited/ {{ proxy_pass http://{authority}; }}
            location /modern/legacy/ {{ proxy_http_version 1.0; proxy_pass http://{authority}; }}
        }}
        location /plain/ {{ proxy_pass http://{authority}; }}
        location /mapped/ {{ proxy_pass http://{authority}/service/; }}
    }}
}}
""")
            args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
            subprocess.run([*args, "-t"], check=True, capture_output=True, timeout=5)
            options = ["-g", "daemon off;"] if name == "nginx" else []
            with running(args + options, port, name), closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
                client.connect()
                peer = client.sock
                cases = [
                    ("GET", "/plain/raw%20item?q=%2f", "/plain/raw%20item?q=%2f", None, 201),
                    ("GET", "/mapped/two%20words?A=%2F", "/service/two%20words?A=%2F", None, 201),
                    ("GET", "/mapped/sub/../leaf?one=1&one=2", "/service/leaf?one=1&one=2", None, 201),
                    ("HEAD", "/mapped/info", "/service/info", None, 201),
                    ("POST", "/mapped/form", "/service/form", b"a=1\x00\xff", 201),
                    ("POST", "/mapped/upload", "/service/upload", bytes(range(256)) * 256, 201),
                    ("GET", "/mapped/missing", "/service/missing", None, 404),
                ]
                for method, path, expected, body, status in cases:
                    client.request(method, path, body=body, headers={"Host": "frontend.test", "X-Example": "observed"})
                    reply = client.getresponse()
                    assert reply.status == status and reply.getheader("X-Origin") == "backend"
                    assert reply.getheader("Content-Type") == "application/octet-stream"
                    assert int(reply.getheader("Content-Length")) == len(BODY)
                    assert reply.headers.get_all("Set-Cookie") == COOKIES
                    assert reply.read() == (b"" if method == "HEAD" else BODY)
                    assert client.sock is peer
                    expected_request = (method, expected, "HTTP/1.0", authority, "close", "observed", body or b"")
                    actual = backend.requests.get(timeout=3)
                    assert actual == expected_request, (name, path, expected_request, actual)
                for path, version in [("/modern/inherited/test", "HTTP/1.1"), ("/modern/legacy/test", "HTTP/1.0")]:
                    client.request("GET", path)
                    reply = client.getresponse()
                    assert reply.status == 201 and reply.read() == BODY
                    actual = backend.requests.get(timeout=3)
                    assert actual[:5] == ("GET", path, version, authority, "close"), actual
                proxy_redirects(client, backend, authority, port)
                intercepted_errors(client, backend)
                request_headers(client, backend, authority, port)
                response_headers(client, backend)
                concurrent_requests(port, backend)
                backend.shutdown()
                backend.server_close()
                client.request("GET", "/mapped/down")
                reply = client.getresponse()
                assert reply.status == 502 and reply.getheader("X-Origin") is None
                reply.read()
                gateway_errors(client)
        finally:
            backend.shutdown()
            server.join(timeout=3)
    print(f"{name}: verified 28 serial and 16 concurrent origin requests plus six origin-refusal cases, including custom error pages.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican is not None:
        exercise(args.barbican, "barbican")
