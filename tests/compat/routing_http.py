"""Differential checks for name-based servers and location selection."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPResponse
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def fixture(port, explicit_default):
    listen = f"listen 127.0.0.1:{port}"
    fallback = " default_server" if explicit_default else ""
    return f"""
events {{}}
http {{
    root primary;
    server {{
        {listen};
        server_name main.test exact.zone.test alias.test;
        location /CaSe {{ root mixed; }}
        location ~ ^/pair/([a-z]+)-\\1[.]ok$ {{ root pair; }}
        location /assets {{
            root assets;
            default_type application/x-asset;
            location /assets/deep {{ root deep; }}
            location ^~ /assets/protected {{ root protected; }}
            location ~ inner[.]bin$ {{ root inner; }}
            location = /assets/item.bin {{ root exact; }}
        }}
        location ^~ /shield {{ root shield; }}
        location ~ [.]bin$ {{ root regex; }}
        location ~* [.]BIN$ {{ root insensitive; }}
        location = /index.html {{ root landing; }}
        location /book/ {{ root book; index start.dat; }}
        location = /book/start.dat {{ root landing; default_type application/x-index; }}
        location /empty/ {{ root book; }}
        location /large/ {{ root book; }}
        location = /large/index.html {{ root landing; }}
        location = /empty/index.html {{ root landing; }}
    }}
    server {{ {listen}{fallback}; server_name fallback; root fallback; }}
    server {{ {listen}; server_name *.zone.test; root wild; }}
    server {{ {listen}; server_name *.sub.zone.test .whole.test; root suffix; }}
    server {{ {listen}; server_name mail.*; root prefix; }}
    server {{ {listen}; server_name mail.internal.*; root longest; }}
    server {{ {listen}; server_name ~^r[0-9]+[.]test$; root firstregex; }}
    server {{ {listen}; server_name ~^r.*[.]test$; root secondregex; }}
    server {{ {listen}; server_name ""; root hostless; }}
}}
"""


def populate(prefix):
    files = {
        "primary": ["index.html", "common.dat", "regular", "encoded%2e", "case", "pair/no-yes.ok", "assets/missing"],
        "mixed": ["case"], "pair": ["pair/yes-yes.ok"],
        "assets": ["assets/read.dat", "assetsNear", "assets/sub/art.dat"],
        "deep": ["assets/deep/read.dat"],
        "protected": ["assets/protected/a.dat"],
        "exact": ["assets/item.bin"],
        "inner": ["assets/inner.bin"],
        "regex": ["assets/deep/a.bin", "assets/protected/a.bin", "else.bin", "caps.BIN"],
        "insensitive": ["caps.BIN"],
        "shield": ["shield/file.bin"],
        "landing": ["index.html", "book/start.dat", "empty/index.html", "large/index.html"],
        "book": ["book/start.dat"],
    }
    for root in ("fallback", "wild", "suffix", "prefix", "longest", "firstregex", "secondregex", "hostless"):
        files[root] = ["index.html", "common.dat"]
    for root, paths in files.items():
        for path in paths:
            f = prefix / root / path
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(f"{root}:{path}".encode())
    (prefix / "book/empty").mkdir()
    (prefix / "book/large").mkdir()
    with (prefix / "book/large/index.html").open("wb") as initial:
        initial.truncate(1024 * 1024 + 1)
    (prefix / "logs").mkdir()


def collect(port, explicit_default):
    expected_default = "fallback" if explicit_default else "primary"
    hosts = [
        ("MAIN.TEST", "primary"), ("alias.test.:8080", "primary"),
        ("exact.zone.test", "primary"), ("zone.test", expected_default),
        ("a.zone.test", "wild"), ("a.b.zone.test", "wild"), ("a.sub.zone.test", "suffix"),
        ("whole.test", "suffix"), ("sub.whole.test", "suffix"),
        ("mail.any.other", "prefix"), ("mail.internal.org", "longest"),
        ("mail.zone.test", "wild"), ("r123.test", "firstregex"), ("rabbit.test", "secondregex"),
        ("unknown", expected_default), ("[::1]:8080", expected_default),
    ]
    paths = [
        ("/", "landing:index.html"), ("/index.html?v=1", "landing:index.html"),
        ("/assets/read.dat", "assets:assets/read.dat"), ("/assetsNear", "assets:assetsNear"),
        ("/assets/deep/read.dat", "deep:assets/deep/read.dat"),
        ("/assets/protected/a.dat", "protected:assets/protected/a.dat"),
        ("/assets/protected/a.bin", "regex:assets/protected/a.bin"),
        ("/assets/deep/a.bin", "regex:assets/deep/a.bin"),
        ("/assets/item.bin", "exact:assets/item.bin"), ("/assets/inner.bin", "inner:assets/inner.bin"),
        ("/shield/file.bin", "shield:shield/file.bin"), ("/else.bin", "regex:else.bin"),
        ("/caps.BIN", ("regex" if sys.platform == "darwin" else "insensitive") + ":caps.BIN"),
        ("/%61ssets//./sub/art.dat?x=/else.bin", "assets:assets/sub/art.dat"),
        ("/encoded%252e", "primary:encoded%2e"), ("/regular?q=.bin", "primary:regular"),
        ("/case", ("mixed" if sys.platform == "darwin" else "primary") + ":case"),
        ("/pair/yes-yes.ok", "pair:pair/yes-yes.ok"), ("/pair/no-yes.ok", "primary:pair/no-yes.ok"),
        ("/large/", "landing:large/index.html"),
        ("/book/", "landing:book/start.dat"), ("/book/start.dat", "landing:book/start.dat"),
    ]
    results = []
    conn = HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        conn.connect()
        original = conn.sock

        def check(host, path, expected, method="GET", headers=None, status=200):
            conn.request(method, path, headers={"Host": host, **(headers or {})})
            resp = conn.getresponse()
            body = resp.read()
            assert resp.status == status and conn.sock is original, (host, path, resp.status, status)
            if expected is not None:
                assert body == expected, (host, path, body, expected)
            # Server-branded HTML for error responses differs between implementations.
            if status < 400:
                key = tuple(resp.getheader(h) for h in ("Content-Type", "Content-Length", "ETag", "Last-Modified", "Content-Range"))
                results.append((status, key, body))
            else:
                results.append((status,))
            return resp.getheader("ETag")

        for host, root in hosts:
            check(host, "/common.dat", f"{root}:common.dat".encode())
        for path, body in paths:
            check("main.test", path, body.encode())
        check("main.test", "/empty/", None, status=403)
        check("main.test", "/assets/missing", None, status=404)
        etag = check("main.test", "/book/", b"", method="HEAD")
        check("main.test", "/book/", b"", headers={"If-None-Match": etag}, status=304)
        check("main.test", "/assets/item.bin", b"exact", headers={"Range": "bytes=0-4"}, status=206)
    finally:
        conn.close()

    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(b"GET /common.dat HTTP/1.0\r\n\r\n")
        response = HTTPResponse(sock)
        response.begin()
        assert response.status == 200 and response.read() == b"hostless:common.dat"
        results.append((200, b"hostless:common.dat"))

    def concurrent(case):
        host, root = case
        with_conn = HTTPConnection("127.0.0.1", port, timeout=4)
        try:
            with_conn.request("GET", "/common.dat", headers={"Host": host})
            resp = with_conn.getresponse()
            assert resp.status == 200 and resp.read() == f"{root}:common.dat".encode(), host
        finally:
            with_conn.close()

    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(concurrent, hosts * 4))
    return results


def compare(nginx, barbican, running):
    count = 0
    with tempfile.TemporaryDirectory(prefix="barbican-routing-") as tmp:
        prefix = Path(tmp)
        populate(prefix)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        args = ["-p", str(prefix) + "/", "-c", "nginx.conf"]
        for explicit in (True, False):
            (prefix / "nginx.conf").write_text(fixture(port, explicit))
            observed = []
            for binary, extra, name in [(nginx, ["-g", "daemon off; master_process off;"], "nginx"),
                                        (barbican, [], "barbican")]:
                subprocess.run([binary, "-t", *args], check=True, capture_output=True, timeout=5)
                with running([binary, *args, *extra], port, name):
                    observed.append(collect(port, explicit))
            for i, (reference, actual) in enumerate(zip(*observed, strict=True)):
                assert reference == actual, (i, reference, actual)
            count += len(observed[0])
    print(f"Matched {count} virtual-host and location cases across two identical-config comparisons.")
