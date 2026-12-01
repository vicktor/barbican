"""Measure URI rewrite flags, changed arguments, captures and redirect locations."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from pathlib import Path
import socket
import tempfile

from static_http import running


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-rewrite-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        (base / "html/file.txt").write_bytes(b"ordinary root")
        (base / "alternate").mkdir()
        (base / "alternate/file.txt").write_bytes(b"break root")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    server {{
        listen 127.0.0.1:{port}; root html;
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
        location /cycle {{ rewrite ^ /cycle last; }}
        location /output/ {{ return 200 "$uri|$args|$request_uri"; }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        stack.enter_context(running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name))
        cases = [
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
