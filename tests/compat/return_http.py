"""Compare terminal rewrite actions with nginx using the same files and requests."""
from http.client import HTTPConnection, HTTPResponse, RemoteDisconnected
from pathlib import Path
import re
import socket
import subprocess
import tempfile


def snapshot(port, method, uri, host, headers):
    conn = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        if host is None:
            conn.connect()
            conn.sock.sendall(f"{method} {uri} HTTP/1.0\r\n\r\n".encode())
            response = HTTPResponse(conn.sock, method=method)
            response.begin()
        else:
            conn.request(method, uri, headers={"Host": host, **headers})
        if uri == "/drop":
            try:
                conn.getresponse()
            except RemoteDisconnected:
                return (444, None, None, None, b"")
            raise AssertionError("return 444 emitted an HTTP response")
        if host is not None:
            response = conn.getresponse()
        data = response.read()
        length = response.getheader("Content-Length")
        if length is not None and method != "HEAD":
            assert len(data) == int(length), (uri, response.headers, data)
        # Compare generated HTML after accounting for the disclosed server signature.
        if response.getheader("Content-Type") == "text/html":
            brand = response.getheader("Server").encode()
            if data.endswith(b"</center>\r\n</body>\r\n</html>\r\n") or method == "HEAD" and response.status >= 300:
                data = data.replace(b"<hr><center>" + brand + b"</center>", b"<hr><center></center>")
                length = int(length) - len(brand)
        return (response.status, response.getheader("Location"), response.getheader("Content-Type"), length, data)
    finally:
        conn.close()


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-return-") as tmp:
        base = Path(tmp)
        (base / "logs").mkdir()
        (base / "html/dir").mkdir(parents=True)
        (base / "html/dir/index.html").touch()
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        (base / "site.conf").write_text(f"""
events {{}}
http {{
    server {{
        listen 127.0.0.1:{port};
        root html; server_name MAIN.Test;
        location = / {{ return 200 ready; }}
        location /info {{ return 200 "$request_method|$host|$uri|$args|$request_uri"; }}
        location /relative {{ return 301 /new?$args; }}
        location /external {{ return https://other.example/new; }}
        location /see {{ return 303 relative; }}
        location /temporary {{ return 307 /new; }}
        location /short {{ return $scheme://$host$request_uri; }}
        location /empty {{ return 204 ignored; }}
        location /notmod {{ return 304; }}
        location /drop {{ return 444; }}
        location /custom {{ return 403 denied; }}
        location /missing {{ return 404; }}
        location /teapot {{ return 418; }}
        location /dyn {{ return 404 $args; }}
        location /named {{ try_files /absent @fallback; }}
        location @fallback {{ return 202 "$uri?$args"; }}
        location /jump {{ try_files /absent /info.html?changed; }}
        location = /dir/index.html {{ return 200 $uri; }}
        location /outer {{ return 410; location /outer/inner {{ return 200 inner; }} location /outer/nested {{ }} }}
        location /typed.html {{ return 201 html; }}
    }}
    server {{
        listen 127.0.0.1:{port}; server_name other.test;
        return 308 https://$host$request_uri;
        return 303 /unreachable;
        location / {{ return 400; }}
    }}
}}
""")
        paths = ["/", "/info.html?raw=%2F", "/info%2Ehtml?encoded", "/relative?q=1", "/short",
                 "/empty", "/notmod", "/drop", "/custom", "/missing", "/teapot", "/dyn", "/dyn?text",
                 "/named?q", "/jump?old", "/dir/", "/outer/x", "/outer/inner", "/typed.html",
                 "/external", "/see", "/temporary"]
        cases = [(method, path, "Example.TEST.:123", {}) for path in paths for method in ("GET", "HEAD")]
        cases += [("POST", "/info?q", "Another.TEST", {}), ("GET", "/outer", "OTHER.test", {}), ("GET", "/info", None, {})]
        cases += [("GET", "/info", "a", fields) for fields in (
            {"Range": "bytes=0-1"}, {"If-Match": '"unknown"'}, {"If-Match": "*"},
            {"If-None-Match": "*"}, {"If-Modified-Since": "Mon, 01 Jan 2001 00:00:00 GMT"},
            {"If-Unmodified-Since": "Mon, 01 Jan 2001 00:00:00 GMT"})]
        reference = []
        for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
            args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
            subprocess.run([*args, "-t"], check=True, capture_output=True)
            log = base / "logs/access.log"
            with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name):
                for i, case in enumerate(cases):
                    actual = snapshot(port, *case)
                    if name == "nginx":
                        reference.append(actual)
                    elif case[1] == "/notmod":
                        assert actual[:3] == reference[i][:3] == (304, None, "text/plain")
                        assert actual[4] == reference[i][4] == b""
                        assert reference[i][3] == "0" and actual[3] in (None, "0")
                    else:
                        assert actual == reference[i], (case, actual, reference[i])
            assert len(re.findall(rb'"(?:GET|HEAD) /drop HTTP/1.1" 444 0 ', log.read_bytes())) == 2, name
            log.unlink()
    print(f"Matched {len(cases)} return responses and silent-close access logs against nginx.")
