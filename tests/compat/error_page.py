"""Exercise nginx special-response dispatch and internal error documents."""
from http.client import HTTPConnection
from pathlib import Path
import socket
import subprocess
import tempfile


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-error-page-") as tmp:
        base = Path(tmp)
        for directory in ("html/dir", "logs", "alt"):
            (base / directory).mkdir(parents=True)
        for name in ("html/index.html", "html/error.html", "alt/message.txt"):
            (base / name).write_bytes(name.encode())
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    root html;
    error_page 404 410 /error.html;
    server {{
        listen 127.0.0.1:{port};
        location /inherited {{ return 410; }}
        location /custom {{ return 410 original; }}
        location /replace {{ error_page 404 =201 /doc/message.txt; }}
        location /doc/ {{ alias alt/; }}
        location /target-status {{ error_page 404 = /message; }}
        location = /message {{ access_log logs/handled.log combined; return 202 "$request_method|$uri|$args|$request_uri"; }}
        location /overwrite {{ error_page 404 =403 /message; }}
        location /explicit {{ error_page 405 = /message?original=$args; return 405; }}
        location /named {{ error_page 405 = @report; return 405; }}
        location @report {{ return 202 "$request_method|$uri|$args|$request_uri"; }}
        location /ext {{ error_page 404 https://$host/moved?$args; }}
        location /permanent {{ error_page 404 =308 https://other.test/link; }}
        location /duplicates {{ error_page 404 /error.html; error_page 404 /absent; }}
        location /local-only {{ error_page 403 /error.html; return 410; }}
        location /gone {{ error_page 410 /absent; return 410; }}
        location /chain {{ recursive_error_pages on; error_page 404 /stage; }}
        location = /stage {{ error_page 403 = /message?chain; return 403; }}
        location /cycle {{ recursive_error_pages on; error_page 404 /cycle; }}
        location /named-missing {{ error_page 404 = @absent; }}
        location /loop {{ error_page 404 /loop; }}
        location /probe {{ try_files /none =410; }}
        location /jump {{ try_files /absent /named?new; }}
        location /found {{ try_files /index.html =404; error_page 416 = /message?uri=$uri; }}
        location /bad-range {{ alias html/index.html; error_page 416 /error.html; }}
        location /precondition {{ alias html/index.html; error_page 412 /error.html; }}
        location /valid {{ error_page 404 =200 /error.html; }}
        location /code {{ error_page 404 = /error.html; }}
        location /redirect {{ error_page 404 /relative; }}
        location = /relative {{ return 301 /new; }}
        location /old {{ error_page 301 = /message; return 301 /elsewhere; }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name named.test;
        return 404; error_page 404 = @asset;
        location @asset {{ try_files /error.html =403; }}
    }}
}}
""")
        paths = ("/", "/missing", "/inherited", "/custom", "/replace", "/target-status", "/overwrite",
                 "/ext?q=1", "/permanent", "/duplicates", "/local-only", "/gone", "/loop", "/probe",
                 "/jump?old", "/valid", "/code", "/redirect", "/old", "/chain", "/cycle", "/named-missing")
        cases = [(method, path, {}) for path in paths for method in ("GET", "HEAD")]
        cases += [("POST", "/explicit?q", {}), ("POST", "/named?q", {}),
                  ("GET", "/bad-range", {"Range": "bytes=900-"}),
                  ("GET", "/found", {"Range": "bytes=900-"}),
                  ("GET", "/precondition", {"If-Match": '"unknown"'}),
                  ("GET", "/missing", {"Range": "bytes=0-1"}),
                  ("GET", "/valid", {"Range": "bytes=0-1"}),
                  ("GET", "/code", {"If-None-Match": "*"}), ("GET", "/server-level", {"Host": "named.test"})]
        results = []
        for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
            args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
            subprocess.run([*args, "-t"], check=True, capture_output=True)
            with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name):
                client = HTTPConnection("127.0.0.1", port, timeout=3)
                for i, (method, path, fields) in enumerate(cases):
                    client.close()
                    client.request(method, path, headers={"Host": "Example.TEST", **fields})
                    res = client.getresponse()
                    data = res.read()
                    brand = res.getheader("Server").encode()
                    length = res.getheader("Content-Length")
                    if method == "GET" and length is not None:
                        assert len(data) == int(length)
                    # Compare generated page lengths after removing the product signature.
                    if res.getheader("Content-Type") == "text/html" and (
                        b"<hr><center>" + brand in data or (method == "HEAD" and
                            results[i - 1][-1].startswith(b"<html>\r\n<head><title>"))):
                        length = str(int(length) - len(brand))
                        data = data.replace(b"<hr><center>" + brand, b"<hr><center>")
                    received = (res.status, *(res.getheader(h) for h in ("Location", "Content-Type",
                                "Accept-Ranges", "Content-Range", "ETag", "Last-Modified")), length, data)
                    if name == "nginx":
                        results.append(received)
                    else:
                        assert received == results[i], (method, path, received, results[i])
                client.close()
            records = (base / "logs/handled.log").read_bytes()
            assert b'"POST /explicit?q HTTP/1.1" 202 ' in records, (name, records)
            assert b'"GET /chain HTTP/1.1" 202 ' in records, (name, records)
            (base / "logs/handled.log").unlink()
    print(f"Compared {len(cases)} error_page responses against nginx.")
