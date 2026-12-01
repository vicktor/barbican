"""Measure request-local rewrite variables before returns, internal redirects and proxying."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import socket
import tempfile

from proxy_retries import origins
from static_http import running


class Observer(BaseHTTPRequestHandler):
    def do_GET(self):
        value = self.headers["X-Label"].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(value)))
        self.end_headers()
        self.wfile.write(value)

    def log_message(self, *_):
        pass


def exercise(binary, name, with_proxy):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-set-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        handler = "return 200 $label;"
        if with_proxy:
            ports, _ = origins(stack, Observer, "A")
            handler = f"proxy_pass http://127.0.0.1:{ports[0]}; proxy_set_header X-Label $label;"
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    map $tag $category {{ first frozen; default "other:$tag"; }}
    map $tag $uncached {{ volatile; first initial; default "current:$tag"; }}
    map $uncached $outer {{ default "seen:$uncached"; }}
    server {{
        listen 127.0.0.1:{port}; root html;
        set $tag "$http_x_token:$uri";
        location /ordered {{
            set $tag first;
            set $snapshot $category;
            set $tag second;
            if ($arg_end = yes) {{ return 200 "$snapshot:$category:$tag"; }}
            set $tag "${{tag}}-later";
            return 200 "$tag:$http_x_token";
        }}
        location /volatile {{
            set $tag first;
            set $snapshot "$outer:$uncached";
            set $tag second;
            return 200 "$snapshot|$outer|$uncached";
        }}
        location /origin {{
            set $label "$tag:$arg_id";
            {handler}
        }}
        location /jump {{ set $tag local; try_files /missing /dest?from=jump; }}
        location /dest {{ return 200 "$tag:$args"; }}
        location /named {{ set $tag local; try_files /missing @end; }}
        location @end {{ return 200 "$tag:$uri"; }}
        location /copy {{ return 200 "$tag"; }}
        location /empty {{ return 200 "unset=[$label]"; }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        stack.enter_context(running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name))

        def get(client, path, token):
            client.request("GET", path, headers={"X-Token": token})
            response = client.getresponse()
            body = response.read().decode()
            assert response.status == 200, (name, path, response.status, body)
            return body

        cases = [
            ("/copy", "one", "one:/copy"), ("/ordered?end=yes", "two", "frozen:frozen:second"),
            ("/ordered", "three", "second-later:three"), ("/origin?id=7", "four", "four:/origin:7"),
            ("/jump", "five", "five:/dest:from=jump"), ("/named", "six", "local:/named"),
            ("/volatile", "six", "seen:initial:initial|seen:initial|current:second"),
            ("/empty", "seven", "unset=[]"),
        ]
        with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
            for path, token, expected in cases:
                actual = get(client, path, token)
                assert actual == expected, (name, path, actual, expected)

        def copy(i):
            token = f"caller-{i}"
            with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
                assert get(client, "/copy", token) == token + ":/copy"

        with ThreadPoolExecutor(max_workers=8) as clients:
            list(clients.map(copy, range(32)))
        mode = "with proxy" if with_proxy else "static only"
        print(f"{name} ({mode}): verified ordered assignments, map caching, redirects and 32 isolated callers.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    for with_proxy in (True, False):
        exercise(args.nginx, "nginx", with_proxy)
        if args.barbican:
            exercise(args.barbican, "barbican", with_proxy)
