"""Compare ordered HTTP IP access rules and their inheritance against nginx."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
import tempfile

from php_fpm import port
from static_http import running


def run(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        http = port()
        (base / "logs").mkdir()
        for path in ("inherit", "replace", "unmatched", "mapped", "closed", "server"):
            (base / path).write_text("ok")
        config = base / "site.conf"
        config.write_text(f"""pid logs/service.pid; error_log stderr; events {{}} http {{
            access_log off; root "{base}";
            deny 198.51.100.4; allow 198.51.100.0/24; allow 2001:db8:23::/48; deny all;
            server {{ listen 127.0.0.1:{http}; server_name local;
                location = / {{ return 200 ready; }}
                set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP;
                location /replace {{ allow 192.0.2.1; deny all; }}
                location /unmatched {{ deny 192.0.2.1; }}
                location /mapped {{ deny ::ffff:192.0.2.1; }}
                location /closed {{ deny all; }}
                location /rewrite {{ deny all; return 204; }}
            }}
            server {{ listen 127.0.0.1:{http}; server_name second;
                allow 127.0.0.1; deny all;
            }}
        }}""")
        cases = [
            ("local", "inherit", "198.51.100.4", 403),
            ("local", "inherit", "198.51.100.5", 200),
            ("local", "inherit", "2001:db8:23::1", 200),
            ("local", "inherit", "2001:db8:24::1", 403),
            ("local", "replace", "198.51.100.5", 403),
            ("local", "replace", "192.0.2.1", 200),
            ("local", "unmatched", "198.51.100.4", 200),
            ("local", "unmatched", "192.0.2.1", 403),
            ("local", "mapped", "::ffff:192.0.2.1", 403),
            ("local", "inherit", "::ffff:198.51.100.5", 200),
            ("local", "closed", "198.51.100.5", 403),
            ("local", "rewrite", "192.0.2.1", 204),
            ("second", "server", "192.0.2.1", 200),
        ]

        def check(case):
            host, path, ip, expected = case
            with closing(HTTPConnection("127.0.0.1", http, timeout=5)) as client:
                client.request("GET", "/" + path, headers={"Host": host, "X-Real-IP": ip})
                response = client.getresponse()
                body = response.read()
                assert response.status == expected, (binary.name, case, response.status)
                if expected == 200:
                    assert body == b"ok"

        for binary in (args.nginx, args.barbican):
            cmd = [binary, "-p", str(base) + "/", "-c", config]
            if binary == args.nginx:
                cmd += ["-g", "daemon off;"]
            with running(cmd, http, binary.name):
                for case in cases:
                    check(case)
                for method, ip, expected in [
                    ("HEAD", "198.51.100.4", 403),
                    ("HEAD", "198.51.100.5", 200),
                    ("POST", "198.51.100.4", 403),
                    ("POST", "198.51.100.5", 405),
                ]:
                    with closing(HTTPConnection("127.0.0.1", http, timeout=5)) as client:
                        client.request(
                            method, "/inherit", headers={"Host": "local", "X-Real-IP": ip}
                        )
                        resp = client.getresponse()
                        assert resp.status == expected, (binary.name, method, ip, resp.status)
                        resp.read()
                with ThreadPoolExecutor(max_workers=8) as clients:
                    list(clients.map(check, cases[:2] * 16))
        print(
            f"{len(cases) + 4} address-policy cases and 32 mixed requests passed on both servers."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, type=Path, required=True)
    run(parser.parse_args())
