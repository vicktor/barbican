"""Observe nginx map matching, variable expansion and Connection at the HTTP origin."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import tempfile
import socket

from proxy_retries import origins
from static_http import running


class Observer(BaseHTTPRequestHandler):
    def do_GET(self):
        names = ["Connection", "X-Class", "X-Chained", "X-Host-Group", "X-Composite", "X-Optional"]
        data = json.dumps([self.headers.get(h) for h in names]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-map-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        ports, _ = origins(stack, Observer, "A")
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        (base / "classification.map").write_text('special exact; "" empty;\n')
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    map $http_upgrade $connection_upgrade {{ default upgrade; '' close; }}
    map $arg_route $class {{
        include classification.map;
        try_files $request_method;
        ~^item-(?<number>[0-9]+)$ item-$number;
        ~*^item- insensitive;
        ~^item fallback-regex;
        default $request_method;
    }}
    map $class $chained {{ exact chain-exact; empty chain-empty; default "group:$class"; }}
    map $http_x_domain $host_group {{
        hostnames;
        api.example.test exact-host;
        .example.test suffix;
        *.deep.example.test deep-suffix;
        server.* prefix;
        server.deep.* deep-prefix;
        ~^regex regex;
        default unknown;
    }}
    map "$request_method:$arg_route" $composite {{ "GET:special" hit; default miss; }}
    map $arg_route $optional {{ special present; }}
    server {{
        listen 127.0.0.1:{port}; root html;
        location /observe {{
            proxy_pass http://127.0.0.1:{ports[0]}; proxy_http_version 1.1;
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header X-Class $class;
            proxy_set_header X-Chained $chained;
            proxy_set_header X-Host-Group $host_group;
            proxy_set_header X-Composite $composite;
            proxy_set_header X-Optional $optional;
        }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        stack.enter_context(running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name))
        cases = [
            ("SPECIAL", "API.EXAMPLE.TEST.", "exact", "chain-exact", "exact-host", "hit", "present"),
            ("", "example.test", "empty", "chain-empty", "suffix", "miss", None),
            ("item-007", "server.deep.example.test", "item-007", "group:item-007", "deep-suffix", "miss", None),
            ("ITEM-007", "server.deep.other", "insensitive", "group:insensitive", "deep-prefix", "miss", None),
            ("item-other", "server.zz", "insensitive", "group:insensitive", "prefix", "miss", None),
            ("item", "regex-box", "fallback-regex", "group:fallback-regex", "regex", "miss", None),
            ("try_files", "api.example.test", "GET", "group:GET", "exact-host", "miss", None),
            ("other", "none", "GET", "group:GET", "unknown", "miss", None),
        ]
        for upgrade in ("", "websocket"):
            with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
                for route, domain, *expected in cases:
                    headers = {"X-Domain": domain}
                    if upgrade:
                        headers.update({"Upgrade": upgrade, "Connection": "Upgrade"})
                    path = "/observe" + ("?rOuTe=" + route if route else "")
                    client.request("GET", path, headers=headers)
                    response = client.getresponse()
                    result = json.loads(response.read())
                    assert response.status == 200 and result == ["upgrade" if upgrade else "close", *expected], (
                        name, path, domain, result, expected)
        print(f"{name}: verified 16 requests through six maps, including captures, wildcard precedence, chaining and empty fields.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
