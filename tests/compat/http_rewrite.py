"""Measure URI rewrite flags, changed arguments, captures and redirect locations."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import socket
import tempfile

from proxy_retries import origins
from static_http import running


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        data = self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-rewrite-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        (base / "html/file.txt").write_bytes(b"ordinary root")
        (base / "alternate").mkdir()
        (base / "alternate/file.txt").write_bytes(b"break root")
        ports, _ = origins(stack, Origin, "A")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    server_names_hash_bucket_size 128;
    server {{
        listen 127.0.0.1:{port}; root html;
        rewrite ^(/.well-known/acme-challenge/.*) $1 break;
        location = /.well-known/acme-challenge/token {{ return 200 proof; }}
        rewrite ^/entry/(.*)$ /output/$1?from=server last;
        location /chain/ {{
            rewrite ^/chain/(.*)$ /temp/$1?first=yes;
            rewrite ^/temp/(.*)$ /output/$1?second=yes last;
            return 409 late;
        }}
        location /discard/ {{ rewrite ^/discard/(.*)$ /output/$1? last; }}
        location /cont/ {{
            rewrite ^/cont/(.*)$ /work/$1?added=yes;
            return 200 "$uri|$args|$request_uri";
        }}
        location /break/ {{
            root alternate;
            rewrite ^/break/(.*)$ /$1 break;
            return 409 late;
        }}
        location /file.txt {{ return 200 "selected location"; }}
        location /jump/ {{ rewrite ^/jump/(.*)$ /go/$1 permanent; }}
        location /away/ {{ rewrite ^/away/(.*)$ https://dest.example/$1?new=yes redirect; }}
        location /implicit/ {{ rewrite ^/implicit/(.*)$ https://dest.example/$1?; }}
        location /again/ {{ rewrite ^/again/(.*)$ /output/$1; }}
        location /query/ {{ rewrite ^/query/(.*)$ /output/end?copy=$1 last; }}
        location /via/ {{
            rewrite ^/via/(.*)$ /new/$1?hop=1 break;
            proxy_pass http://127.0.0.1:{ports[0]}/ignored/;
        }}
        location /handoff/ {{ rewrite ^/handoff/(.*)$ /up/$1 last; }}
        location /up/ {{ proxy_pass http://127.0.0.1:{ports[0]}/origin/; }}
        location /cycle {{ rewrite ^ /cycle last; }}
        location /output/ {{ return 200 "$uri|$args|$request_uri"; }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        stack.enter_context(running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name))
        cases = [
            ("/.well-known/acme-challenge/token", 200, "proof"),
            ("/entry/book?q=7", 200, "/output/book|from=server&q=7|/entry/book?q=7"),
            ("/chain/red?orig=1", 200, "/output/red|second=yes&first=yes&orig=1|/chain/red?orig=1"),
            ("/discard/key?q=old", 200, "/output/key||/discard/key?q=old"),
            ("/cont/blue?q=1", 200, "/work/blue|added=yes&q=1|/cont/blue?q=1"),
            ("/break/file.txt?x=3", 200, "break root"),
            ("/file.txt", 200, "selected location"),
            ("/again/key", 200, "/output/key||/again/key"),
            ("/jump/tag?old=1", 301, f"http://frontend.test:{port}/go/tag?old=1"),
            ("/away/tag?old=1", 302, "https://dest.example/tag?new=yes&old=1"),
            ("/implicit/tag?old=1", 302, "https://dest.example/tag"),
            ("/jump/hello%20world", 301, f"http://frontend.test:{port}/go/hello%20world"),
            ("/query/red%20blue?x=1", 200, "/output/end|copy=red%20blue&x=1|/query/red%20blue?x=1"),
            ("/via/key?x=1", 200, "/new/key?hop=1&x=1"),
            ("/handoff/abc?x=2", 200, "/origin/abc?x=2"),
            ("/cycle", 500, None),
        ]
        with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
            for path, status, expected in cases:
                client.request("GET", path, headers={"Host": "frontend.test"})
                response = client.getresponse()
                body = response.read().decode()
                observed = response.getheader("Location") if status in (301, 302) else body
                assert response.status == status and (expected is None or observed == expected), (
                    name, path, response.status, observed, expected)
        print(f"{name}: verified {len(cases)} rewrite results including last, break, redirects, argument order and cycle handling.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
