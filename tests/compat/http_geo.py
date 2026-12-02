"""Compare CIDR geo variables at a local origin using one keep-alive connection."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import socket
import tempfile

from proxy_retries import origins
from static_http import running


class Observer(BaseHTTPRequestHandler):
    def do_GET(self):
        names = ["X-Peer-Class", "X-Class", "X-Optional", "X-Group"]
        body = json.dumps([self.headers.get(key) for key in names]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-geo-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        ports, _ = origins(stack, Observer, "A")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        (base / "ranges.inc").write_text("192.0.2.0/24 subnet; 192.0.2.128/25 upper;")
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    root html;
    geo $peer_class {{ default outside; 127.0.0.0/8 local; }}
    geo $realip_remote_addr $from_edge {{ default 0; 127.0.0.1/32 1; }}
    geo $realip_remote_addr $from_other_edge {{ default 0; 192.0.2.0/24 1; }}
    map $http_x_address $source {{ default $http_x_address; alias 192.0.2.1; }}
    geo $source $class {{
        default other; include ranges.inc;
        192.0.2.135 narrow; 192.0.2.136 removed; delete 192.0.2.136;
        2001:db8::/32 v6; 2001:db8:0:1::/64 v6-subnet;
        255.255.255.255 invalid;
    }}
    geo $http_x_address $optional {{ 192.0.2.135 present; }}
    map $class $group {{ default "class:$class"; }}
    server {{
        listen 127.0.0.1:{port};
        location /observe {{
            proxy_pass http://127.0.0.1:{ports[0]};
            proxy_set_header X-Peer-Class $peer_class;
            proxy_set_header X-Class $class;
            proxy_set_header X-Optional $optional;
            proxy_set_header X-Group $group;
        }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name edge.test;
        set_real_ip_from 127.0.0.1/32; real_ip_header CF-Connecting-IP;
        if ($from_edge = 0) {{ return 403; }}
        location / {{ return 200 "$remote_addr|$realip_remote_addr"; }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name direct.test;
        set_real_ip_from 192.0.2.0/24; real_ip_header CF-Connecting-IP;
        if ($from_other_edge = 0) {{ return 403; }}
        location / {{ return 200 ready; }}
    }}
}}
""")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        stack.enter_context(running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name))
        cases = [
            ("192.0.2.1", "subnet"), ("192.0.2.127", "subnet"), ("192.0.2.128", "upper"),
            ("192.0.2.135", "narrow"), ("192.0.2.136", "upper"), ("::ffff:192.0.2.135", "narrow"),
            ("alias", "subnet"), ("198.51.100.1", "other"), ("2001:db8::1", "v6"),
            ("2001:db8:0:1::8", "v6-subnet"), ("2001:db9::1", "other"), ("invalid", "invalid"),
            ("255.255.255.255", "invalid"), (None, "invalid"),
        ]
        with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
            for address, expected in cases:
                client.request("GET", "/observe", headers={"X-Address": address} if address else {})
                response = client.getresponse()
                observed = json.loads(response.read())
                optional = "present" if expected == "narrow" else None
                assert (response.status, observed) == (200, ["local", expected, optional, "class:" + expected]), (
                    name, address, observed)
            for host, claimed, status, body in (
                ("edge.test", "198.51.100.10", 200, b"198.51.100.10|127.0.0.1"),
                ("direct.test", "192.0.2.1", 403, None),
                ("direct.test", None, 403, None),
                ("other.test", "192.0.2.1", 200, b"ready"),
            ):
                fields = {"Host": host}
                if claimed:
                    fields["CF-Connecting-IP"] = claimed
                client.request("GET", "/", headers=fields)
                response = client.getresponse()
                data = response.read()
                assert response.status == status and (body is None or data == body), (name, host, response.status, data)
        print(f"{name}: verified {len(cases)} CIDR selections and 4 origin access cases.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")
