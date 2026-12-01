"""Compare complete combined log files, including the clock and escape sequences."""
import base64
import os
import socket
import subprocess
import tempfile
import time
from datetime import datetime
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo


FILES = ("access.log", "site.log", "copy.log", "index.log", "errors.log")
SEED = b"existing log entry\n"
ZONE = "Europe/Madrid"


def send(conn, method, uri, host="default.test", fields=()):
    conn.putrequest(method, uri, skip_host=True, skip_accept_encoding=True)
    conn.putheader("Host", host)
    for name, value in fields:
        conn.putheader(name, value)
    conn.endheaders()
    resp = conn.getresponse()
    return resp.status, resp.read(), resp.getheader("ETag")


def exercise(prefix, port, binary, name, extra, running):
    logs = prefix / "logs"
    for filename in FILES:
        (logs / filename).write_bytes(SEED)
    common = ["-p", str(prefix) + "/", "-c", "nginx.conf"]
    subprocess.run([binary, "-t", *common], capture_output=True, check=True, timeout=5)
    with running([binary, *common, *extra], port, name):
        # The readiness probe uses another connection. Its response can arrive
        # before its blocking log append finishes on a different worker.
        deadline = time.monotonic() + 3
        while b'"HEAD / HTTP/1.1"' not in (logs / "access.log").read_bytes():
            if time.monotonic() >= deadline:
                raise AssertionError(f"{name} did not log its readiness request")
            time.sleep(.005)
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.connect()
            original = conn.sock
            status, body, tag = send(conn, "GET", "/data.bin?q=orig%20url")
            assert (status, len(body)) == (200, 96)
            cases = [
                ("GET", "/data.bin", [("Range", "bytes=2-5")], 206, 4),
                ("GET", "/data.bin", [("If-None-Match", tag)], 304, 0),
                ("HEAD", "/missing", [], 404, 0),
                ("HEAD", "/data.bin", [("Range", "bytes=2-5")], 206, 0),
                ("HEAD", "/data.bin", [("User-Agent", b'Browser/"a"\\\xff\tX'),
                                       ("Referer", b'https://test/"ref"'),
                                       ("Authorization", b"Basic " + base64.b64encode(b"guest:private-token"))], 200, 0),
                ("GET", "/data.bin", [("User-Agent", ""), ("Referer", ""), ("Authorization", "Bearer private-token")], 200, 96),
                ("HEAD", "/data.bin", [("User-Agent", "one"), ("User-Agent", "two"),
                                       ("Referer", "first"), ("Referer", "second")], 200, 0),
            ]
            for method, uri, fields, status, size in cases:
                actual, body, _ = send(conn, method, uri, fields=fields)
                assert (actual, len(body)) == (status, size)
            for path, code in [("/data.bin", 200), ("/quiet/data.bin", 200),
                               ("/folder/", 200), ("/missing", 404)]:
                status, _, _ = send(conn, "HEAD", path, "named.test")
                assert status == code
            for method in ("GET", "HEAD"):
                status, body, _ = send(conn, method, "/custom-error")
                assert status == 404 and body == (bytes(range(96)) if method == "GET" else b"")
            status, error_body, _ = send(conn, "GET", "/different-error")
            assert status == 404 and conn.sock is original
            assert send(conn, "POST", "/quiet/data.bin", host="named.test")[0] == 405
        finally:
            conn.close()
        # The socket may have completed before the final file append.
        deadline = time.monotonic() + 2
        while not (logs / "errors.log").read_bytes().endswith(b' "-" "-"\n'):
            if time.monotonic() > deadline:
                raise AssertionError("access log write did not finish")
            time.sleep(.002)
    data = {n: (logs / n).read_bytes() for n in FILES}
    assert all(v.startswith(SEED) and b"private-token" not in v for v in data.values())
    assert data["site.log"] == data["copy.log"]
    assert [len(data[n].splitlines()) - 1 for n in FILES] == [11, 2, 2, 1, 1], data
    assert b'"GET /custom-error HTTP/1.1" 404 96 ' in data["access.log"]
    assert b'"HEAD /custom-error HTTP/1.1" 404 0 ' in data["access.log"]
    assert b'/quiet/' not in b"".join(data.values())
    assert b'"HEAD /folder/ HTTP/1.1" 200 0' in data["index.log"]
    assert b' - guest [' in data["access.log"] and b'Browser/\\x22a\\x22\\x5C\\xFF\\x09X' in data["access.log"]
    # This GET has different response bodies. Each server must log its actual wire length.
    assert f'"GET /different-error HTTP/1.1" 404 {len(error_body)} '.encode() in data.pop("errors.log")
    return data, len(error_body)


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-combined-") as tmp, patch.dict(os.environ, TZ=ZONE):
        prefix = Path(tmp)
        for directory in ("logs", "html/quiet", "html/folder"):
            (prefix / directory).mkdir(parents=True)
        for file in ("index.html", "data.bin", "quiet/data.bin", "folder/index.html"):
            (prefix / "html" / file).write_bytes(bytes(range(96)))
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        (prefix / "nginx.conf").write_text(f"""
events {{}}
http {{
    root html;
    server {{
        listen 127.0.0.1:{port};
        server_name default.test;
        location = /custom-error {{ error_page 404 /data.bin; }}
        location = /different-error {{ access_log logs/errors.log; }}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name named.test;
        access_log logs/site.log combined;
        access_log logs/copy.log;
        location /quiet/ {{ access_log off; }}
        location = /folder/index.html {{ access_log logs/index.log; }}
    }}
}}
""")
        # Both strict checkers must surface a broken destination even if a
        # child overrides it, or the same level turns access logging off.
        for directives in ["access_log absent/access.log; server { access_log off;",
                           "server { access_log absent/access.log; access_log off;"]:
            config = f"events {{}} http {{ root html; {directives} listen 127.0.0.1:{port}; }} }}"
            (prefix / "bad.conf").write_text(config)
            for binary in (nginx, barbican):
                result = subprocess.run([binary, "-t", "-p", str(prefix) + "/", "-c", "bad.conf"],
                                        capture_output=True, timeout=5)
                assert result.returncode and b"absent/access.log" in result.stderr, result.stderr

        # Run both on the same port within one real clock second. Retry only
        # clock-boundary crossings. Never rewrite, remove or mask timestamps.
        for _ in range(5):
            time.sleep(1.02 - time.time() % 1)
            second = int(time.time())
            reference, ngsize = exercise(prefix, port, nginx, "nginx", ["-g", "daemon off; master_process off;"], running)
            actual, bbsize = exercise(prefix, port, barbican, "barbican", [], running)
            if second == int(time.time()):
                stamp = datetime.fromtimestamp(second, ZoneInfo(ZONE)).strftime("[%d/%b/%Y:%H:%M:%S %z]").encode()
                for key in actual:
                    assert actual[key] == reference[key], (key, reference[key], actual[key])
                    assert all(stamp in line for line in actual[key].splitlines()[1:])
                print(f"Matched {sum(len(v.splitlines()) - 1 for v in actual.values())} combined records byte for byte; "
                      f"GET 404 separately logged the actual {bbsize} (Barbican) and {ngsize} (nginx) body bytes.")
                return
        raise AssertionError("could not run both workloads in the same clock second")
