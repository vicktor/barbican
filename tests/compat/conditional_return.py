"""Compare server and location rewrite conditions against live nginx responses."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from pathlib import Path
import socket
import tempfile

from static_http import running


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-conditional-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        (base / "html/ordinary").write_bytes(b"file")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    root html;
    server {{
        listen 127.0.0.1:{port};
        if ($host = cert.example.test) {{ return 301 https://$host$request_uri; }}
        if ($uri = /internal) {{ return 200 "server:$args"; }}
        location /ordered {{
            if ($args = early) {{ return 201 first; }}
            if ($args) {{ return 202 "value:$args"; }}
            return 203 fallback;
            if ($args != unreachable) {{ return 409 late; }}
        }}
        location /pattern {{
            if ($args ~ ^exact$) {{ return 200 sensitive; }}
            if ($args ~* ^mixed$) {{ return 201 insensitive; }}
            if ($args !~* ^pass$) {{ return 202 other; }}
            if ($request_method !~ ^(?:GET|HEAD)$) {{ return 405; }}
            return 203 allowed;
        }}
        location /method {{
            if ($request_method != GET) {{ return 200 "method:$request_method"; }}
            return 200 ordinary;
        }}
        location /internal {{ return 200 location; }}
        location /jump {{ try_files /missing /internal?again; }}
        location /named {{ try_files /missing @handler; }}
        location @handler {{
            if ($uri = /named) {{ return 201 named; }}
            return 404;
        }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name terminal;
        if ($request_method = POST) {{ return 200 posted; }}
        return 404;
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        stack.enter_context(running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name))
        cases = [
            ("GET", "cert.example.test", "/ordinary?q=1", 301, "https://cert.example.test/ordinary?q=1"),
            ("GET", "ordinary", "/ordinary", 200, b"file"),
            ("GET", "ordinary", "/ordered?early", 201, b"first"),
            ("GET", "ordinary", "/ordered?EARLY", 202, b"value:EARLY"),
            ("GET", "ordinary", "/ordered?0", 203, b"fallback"),
            ("GET", "ordinary", "/ordered", 203, b"fallback"),
            ("GET", "ordinary", "/ordered?00", 202, b"value:00"),
            ("POST", "ordinary", "/method", 200, b"method:POST"),
            ("GET", "ordinary", "/method", 200, b"ordinary"),
            ("GET", "ordinary", "/pattern?exact", 200, b"sensitive"),
            ("GET", "ordinary", "/pattern?EXACT", 202, b"other"),
            ("GET", "ordinary", "/pattern?mIXed", 201, b"insensitive"),
            ("POST", "ordinary", "/pattern?PASS", 405, None),
            ("GET", "ordinary", "/pattern?pass", 203, b"allowed"),
            ("GET", "ordinary", "/internal?first", 200, b"server:first"),
            ("GET", "ordinary", "/jump", 200, b"server:again"),
            ("GET", "ordinary", "/named", 201, b"named"),
            ("POST", "terminal", "/ordinary", 200, b"posted"),
            ("GET", "terminal", "/ordinary", 404, None),
        ]
        with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
            for method, host, path, status, expected in cases:
                client.request(method, path, headers={"Host": host})
                response = client.getresponse()
                body = response.read()
                observed = response.getheader("Location") if status == 301 else body
                assert response.status == status and (expected is None or observed == expected), (
                    name, method, host, path, response.status, observed)
        print(f"{name}: verified {len(cases)} conditional responses including internal and named redirects.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
