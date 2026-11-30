"""Compare error severity routing, inherited destinations, and live log rotation."""
from http.client import HTTPConnection
from pathlib import Path
import re
import socket
import subprocess
import tempfile

from reload import until


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-error-log-") as tmp:
        base = Path(tmp)
        for directory in ("html/empty", "html/info", "logs"):
            (base / directory).mkdir(parents=True)
        for name in ("html/index.html", "html/info/ok"):
            (base / name).write_bytes(b"ok")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        config = f"""
error_log logs/main notice;
events {{}}
http {{
    access_log off; root html;
    server {{
        listen 127.0.0.1:{port};
        location /returned {{ return 404; }}
        location /probe {{ try_files /missing-probe =404; }}
        location /info {{ error_log logs/info info; }}
        location /quiet {{ error_log logs/critical crit; }}
        location /two {{
            error_log logs/first error; error_log logs/second warn;
            location /two/child {{ }}
        }}
        location /stderr {{ error_log stderr; }}
        location /handled {{ error_page 404 /page-missing; error_log logs/source; }}
        location = /page-missing {{ error_log logs/target; }}
    }}
    server {{ listen 127.0.0.1:{port}; server_name other.test; error_log logs/server; }}
}}
"""
        for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
            (base / "test.conf").write_text(config)
            args = [binary, "-p", str(base) + "/", "-c", "test.conf"]
            subprocess.run([*args, "-t"], check=True, capture_output=True)
            out = base / "stderr.txt"
            logs = base / "logs"

            def read(log):
                path = out if log == "stderr" else logs / log
                return path.read_bytes() if path.exists() else b""

            def markers(log):
                return [m.decode() for m in re.findall(rb'\[error\][^\n]*?request: "GET (/[^? "]+)', read(log))]

            with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name, out):
                conn = HTTPConnection("127.0.0.1", port, timeout=3)

                def get(path, status, host="site.test"):
                    conn.request("GET", path, headers={"Host": host, "Authorization": "Bearer do-not-log"})
                    res = conn.getresponse()
                    res.read()
                    assert res.status == status, (name, path, res.status)

                for path, code in (("/main-missing", 404), ("/empty/", 403), ("/returned", 404),
                                   ("/probe", 404), ("/quiet", 404), ("/two/child", 404),
                                   ("/stderr?secret=query-value", 404), ("/handled", 404)):
                    get(path, code)
                get("/vhost-miss", 404, "other.test")
                get("/info/ok", 200)
                conn.close()
                until(lambda: b"closed keepalive connection" in read("info"), (name, "info"))
                names = ["main", "critical", "first", "second", "stderr", "source", "target", "server"]
                expected = [["/main-missing", "/empty/"], [], ["/two/child"], ["/two/child"],
                            ["/stderr"], ["/handled"], ["/handled"], ["/vhost-miss"]]
                assert [markers(n) for n in names] == expected, (name, {n: markers(n) for n in names})
                assert b"do-not-log" not in read("stderr")
                if name == "barbican":
                    assert b"query-value" not in read("stderr")
                old = logs / "first.1"
                (logs / "first").rename(old)
                get("/two/before", 404)
                until(lambda: "/two/before" in markers("first.1"), (name, "before reopen"))
                subprocess.run([*args, "-s", "reopen"], check=True, capture_output=True)
                def switched():
                    get("/two/reopened", 404)
                    return "/two/reopened" in markers("first")
                until(switched, (name, "reopen"))
                before = old.read_bytes()
                get("/two/after", 404)
                assert "/two/after" in markers("first") and old.read_bytes() == before
                conn.close()
                assert b"[notice]" in read("main") and b"reopening logs" in read("main")
            for implicit, destination in ((True, "error.log"), (False, "http")):
                default = config.replace("error_log logs/main notice;", "")
                if not implicit:
                    default = default.replace("http {", "http { error_log logs/http;")
                (base / "test.conf").write_text(default)
                with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name, out):
                    conn = HTTPConnection("127.0.0.1", port, timeout=3)
                    get("/default-check", 404)
                    conn.close()
                    until(lambda: "/default-check" in markers(destination), (name, destination))
            for path in logs.iterdir():
                path.unlink()
            (base / "test.conf").write_text(config.replace("logs/critical", "unavailable/error"))
            failed = subprocess.run([*args, "-t"], capture_output=True)
            assert failed.returncode != 0 and b"unavailable/error" in failed.stderr, (name, failed.stderr)
    print("Matched error_log severity, inherited and multiple destinations, internal redirects, keep-alive close, -t failure and log rotation.")
