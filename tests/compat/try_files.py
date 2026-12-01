"""Check ordered probes, directory and index handling, and internal fallback routing."""
from http.client import HTTPConnection
from pathlib import Path
import socket
import subprocess
import tempfile


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-try-files-") as tmp:
        base = Path(tmp)
        for directory in ("html/dir", "html/assets", "html/empty", "alternate", "alias", "logs"):
            (base / directory).mkdir(parents=True)
        for path in ("html/index.html", "html/dir/index.html", "html/style.css", "html/final.txt",
                     "html/args-a", "html/args-b", "alternate/final.txt", "alias/local", "alias/backup"):
            (base / path).write_bytes(path.encode())
        private = base / "html/unreadable"
        private.write_bytes(b"fixture")
        private.chmod(0)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        conf = f"""
events {{}}
http {{
    root html;
    server {{
        listen 127.0.0.1:{port};
        try_files /missing /index.html =404;
        location /dir {{ try_files $uri $uri/ =418; }}
        location = /dir/index.html {{ try_files /style.css =404; default_type text/x-index; }}
        location /empty {{ try_files $uri/ =410; }}
        location /permissions {{ try_files /unreadable /style.css =404; }}
        location /ordered {{ try_files /missing /dir /final.txt /style.css =404; default_type text/x-hit; }}
        location /static/ {{ try_files $uri =404; }}
        location /redirect {{ try_files /missing /final.txt; }}
        location = /final.txt {{ root alternate; default_type text/x-fallback; }}
        location /named {{ try_files /missing @asset; }}
        location @asset {{ try_files /style.css =404; default_type text/x-named; }}
        location /error {{ try_files /none =410; }}
        location /cycle {{ try_files /none /cycle; }}
        location /select {{ try_files /args-$args =404; }}
        location /jump {{ try_files /missing /select?$query_string; }}
        location /noquery {{ try_files /missing /select; }}
        location /assets/ {{ alias alias/; try_files $uri /backup =404; }}
        location /literal {{ try_files /missing /dir/?from=$args; }}
        location /plain/ {{ }}
    }}
}}
"""
        (base / "site.conf").write_text(conf)
        cases = [
            ("/", 200, "html/index.html", "text/html"),
            ("/ordered", 200, "html/final.txt", "text/x-hit"),
            ("/redirect", 200, "alternate/final.txt", "text/x-fallback"),
            ("/named", 200, "html/style.css", "text/x-named"),
            ("/dir/", 200, "html/style.css", "text/x-index"),
            ("/dir?keep=1", 301, None, f"http://example.test:{port}/dir/?keep=1"),
            ("/permissions", 403, None, None),
            ("/empty/", 403, None, None), ("/error", 410, None, None),
            ("/cycle", 500, None, None), ("/static/no-file", 404, None, None),
            ("/plain/missing", 404, None, None),
            ("/jump?a", 200, "html/args-a", "text/plain"),
            ("/jump?b", 200, "html/args-b", "text/plain"), ("/noquery?a", 404, None, None),
            ("/assets/local", 200, "alias/local", "text/plain"),
            ("/assets/absent", 200, "alias/backup", "text/plain"),
            ("/literal", 200, "html/style.css", "text/x-index"),
        ]
        errors = {}
        for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
            args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
            subprocess.run([*args, "-t"], check=True, capture_output=True)
            with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name):
                client = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    for url, status, expected, header in cases:
                        for method in ("GET", "HEAD"):
                            client.request(method, url, headers={"Host": "example.test"})
                            res = client.getresponse()
                            content = res.read()
                            assert res.status == status, (name, url, res.status, content)
                            if status >= 400:
                                assert res.getheader("Content-Type") == "text/html"
                                length = int(res.getheader("Content-Length"))
                                brand = res.getheader("Server").encode()
                                footer = b"<hr><center>" + brand + b"</center>"
                                if method == "GET":
                                    assert footer in content and len(content) == length
                                else:
                                    assert not content
                                normalized = (content.replace(footer, b"<hr><center></center>"), length - len(brand))
                                if name == "nginx":
                                    errors[url, method] = normalized
                                else:
                                    assert normalized == errors[url, method], (method, url, normalized)
                            if status == 301:
                                assert res.getheader("Location") == header, (name, url, res.headers)
                            if expected is not None:
                                assert res.getheader("Content-Type") == header, (name, url, res.headers)
                                assert int(res.getheader("Content-Length")) == len(expected)
                                assert content == (expected.encode() if method == "GET" else b""), (name, url, content)
                    client.request("GET", "/named", headers={"Range": "bytes=0-3"})
                    res = client.getresponse()
                    assert res.status == 206 and res.read() == b"html"
                finally:
                    client.close()
    print(f"Matched {2 * len(cases) + 1} try_files responses against nginx.")
