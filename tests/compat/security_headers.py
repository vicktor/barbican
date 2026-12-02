"""Differential for literal security headers at the final response scope."""

import argparse
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
import subprocess
import tempfile

from php_fpm import port
from static_http import running

FIELDS = {
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
}


def run(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        http = port()
        (base / "logs").mkdir()
        (base / "file").write_bytes(b"resource")
        conf = base / "main.conf"
        baseline = (("referrer-policy", "same-origin"),)
        child = (
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("content-security-policy-report-only", "default-src 'self'"),
            ("content-security-policy-report-only", "object-src 'none'"),
        )
        always = tuple(h for h in child if h[0] != "x-content-type-options")
        conf.write_text(f"""pid logs/service.pid; error_log stderr; events {{}} http {{ access_log off;
         root "{base}"; server_tokens off; autoindex off;
         add_header Referrer-Policy same-origin always;
         server {{ listen 127.0.0.1:{http}; server_name parent;
             location = / {{return 200 ready;}}
         }}
         server {{ listen 127.0.0.1:{http}; server_name child; server_tokens off; autoindex off;
             add_header X-Content-Type-Options nosniff;
             add_header X-Frame-Options DENY always;
             add_header Content-Security-Policy-Report-Only "default-src 'self'" always;
             add_header Content-Security-Policy-Report-Only "object-src 'none'" always;
             location /empty {{ add_header Permissions-Policy "" always; return 200 ok; }}
             location /redirect {{ autoindex off; server_tokens off; return 308 https://example.test/; }}
             location /internal {{ error_page 404 /custom; }}
             location = /custom {{ add_header Strict-Transport-Security max-age=60 always; return 404; }}
         }}
        }}""")
        sub = base / "directory"
        sub.mkdir()
        (sub / "member.txt").write_text("private fixture")
        indexed = base / "indexed"
        indexed.mkdir()
        (indexed / "index.html").write_text("public index")
        cases = [
            ("parent", "GET", "/file", {}, 200, baseline),
            ("parent", "GET", "/directory/", {}, 403, baseline),
            ("parent", "GET", "/indexed/", {}, 200, baseline),
            ("parent", "GET", "/missing", {}, 404, baseline),
            ("child", "GET", "/file", {}, 200, child),
            ("child", "HEAD", "/file", {}, 200, child),
            ("child", "GET", "/file", {"Range": "bytes=1-3"}, 206, child),
            ("child", "GET", "/file", {"If-None-Match": "*"}, 304, child),
            ("child", "GET", "/missing", {}, 404, always),
            ("child", "GET", "/redirect", {}, 308, child),
            ("child", "GET", "/empty", {}, 200, ()),
            ("child", "GET", "/internal", {}, 404, (("strict-transport-security", "max-age=60"),)),
            ("child", "POST", "/file", {}, 405, always),
        ]
        for binary in (args.nginx, args.barbican):
            cmd = [binary, "-p", str(base) + "/", "-c", conf]
            if binary == args.nginx:
                cmd += ["-g", "daemon off;"]
            with running(cmd, http, binary.name):
                for host, method, path, headers, status, wanted in cases:
                    with closing(HTTPConnection("127.0.0.1", http, timeout=5)) as client:
                        client.request(method, path, headers={"Host": host, **headers})
                        reply = client.getresponse()
                        values = [
                            (n.lower(), v) for n, v in reply.getheaders() if n.lower() in FIELDS
                        ]
                        body = reply.read()
                        if path == "/directory/":
                            assert b"member.txt" not in body
                        elif path == "/indexed/":
                            assert body == b"public index"
                        product = "nginx" if binary == args.nginx else "Barbican"
                        assert reply.getheader("Server") == product
                        if path == "/redirect":
                            assert f"<hr><center>{product}</center>".encode() in body

                        assert reply.status == status and sorted(
                            values, key=lambda h: h[0]
                        ) == sorted(wanted, key=lambda h: h[0]), (
                            binary.name,
                            method,
                            path,
                            reply.status,
                            values,
                        )
        for invalid in (
            "add_header Referrer-Policy $host;",
            "add_header Content-Language en;",
            "add_header Referrer-Policy same-origin sometimes;",
            "add_header Referrer-Policy same-origin;" * 65,
        ):
            conf.write_text(
                f"events {{}} http {{ server {{ listen 127.0.0.1:{http}; {invalid} }} }}"
            )
            result = subprocess.run(
                [args.barbican, "-p", base, "-c", conf, "-t"], capture_output=True
            )
            assert result.returncode and b"add_header" in result.stderr
        for invalid in ("autoindex on;", "autoindex off; autoindex off;"):
            conf.write_text(f"events {{}} http {{ server {{ listen 127.0.0.1:{http}; {invalid} }} }}")
            result = subprocess.run([args.barbican, "-p", base, "-c", conf, "-t"], capture_output=True)
            assert result.returncode and b"autoindex" in result.stderr
        for invalid in ("server_tokens on;", "server_tokens build;", "server_tokens off;" * 2):
            conf.write_text(
                f"events {{}} http {{ server {{ listen 127.0.0.1:{http}; {invalid} }} }}"
            )
            result = subprocess.run(
                [args.barbican, "-p", base, "-c", conf, "-t"], capture_output=True
            )
            assert result.returncode and b"server_tokens" in result.stderr
        print(f"{len(cases)} final response header sets matched for each server.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, type=Path, required=True)
    run(parser.parse_args())
