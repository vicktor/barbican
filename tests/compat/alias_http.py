"""Compare bytes, types and routing when a location substitutes a filesystem path."""
from http.client import HTTPConnection
from pathlib import Path
import socket
import subprocess
import tempfile


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-alias-") as tmp:
        base = Path(tmp)
        for directory in ("html", "html/one two", "media", "media/sub", "override/assets/own", "logs"):
            (base / directory).mkdir(parents=True)
        for name in ("html/index.html", "media/index.html", "media/raw.bin", "media/sub/a.jpg",
                     "media/literal%20name", "override/assets/own/a.jpg", "media/other", "media/pre_item", "media/item"):
            (base / name).write_bytes(name.encode())
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        conf = f"""
events {{}}
http {{
    root html;
    server {{
        listen 127.0.0.1:{port};
        location /assets/ {{
            alias media/;
            location /assets/sub/ {{ default_type application/x-sub; }}
            location /assets/own/ {{ root override; }}
        }}
        location = /album {{ alias media/; }}
        location = /rename.html {{ alias media/raw.bin; }}
        location ^~ /plain {{ alias media; }}
        location /prefix_ {{ alias media/pre_; }}
        location ~ "^/captures/(.+)\\.html$" {{ alias media/$1; }}
        location ~ "^/named/(?<folder>sub)/(?<photo>.+)$" {{ alias media/${{folder}}/$photo; }}
        location ~ "^/optional/(pre_)?(item)$" {{ alias media/$1$2; }}
        location ~ "^/nest/(?<parent>sub)/" {{
            alias media/$parent/$1;
            location ~ "^/nest/sub/(.+)$" {{ }}
        }}
        location ~ ^/fixed/ {{ alias "{base}/media/raw.bin"; }}
        location /index/ {{ alias media/; }}
        location = /index/index.html {{ alias media/other; }}
        location /share/ {{ alias media/; }}
        location = /share/index.html {{ alias media/raw.bin; }}
    }}
}}
"""
        file = base / "site.conf"
        file.write_text(conf)
        cases = [
            ("/", "html/index.html", "text/html"), ("/assets/", "media/index.html", "text/html"),
            ("/assets/raw.bin?x=1", "media/raw.bin", "text/plain"),
            ("/assets/sub/a.jpg", "media/sub/a.jpg", "image/jpeg"),
            ("/assets/own/a.jpg", "override/assets/own/a.jpg", "image/jpeg"),
            ("/assets/literal%2520name", "media/literal%20name", "text/plain"),
            ("/rename.html", "media/raw.bin", "text/html"), ("/plain/raw.bin", "media/raw.bin", "text/plain"),
            ("/prefix_item", "media/pre_item", "text/plain"),
            ("/fixed/virtual.jpg", "media/raw.bin", "image/jpeg"),
            ("/captures/raw.bin.html", "media/raw.bin", "text/html"),
            ("/captures/literal%2520name.html", "media/literal%20name", "text/html"),
            ("/named/sub/a.jpg", "media/sub/a.jpg", "image/jpeg"),
            ("/optional/item", "media/item", "text/plain"),
            ("/optional/pre_item", "media/pre_item", "text/plain"),
            ("/nest/sub/a.jpg", "media/sub/a.jpg", "image/jpeg"),
            ("/share/", "media/raw.bin", "text/html"), ("/index/", "media/other", "text/html"),
        ]
        for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
            args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
            subprocess.run([*args, "-t"], check=True, capture_output=True)
            with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port, name):
                client = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    for url, expected, mime in cases:
                        for method in ("GET", "HEAD"):
                            client.request(method, url)
                            result = client.getresponse()
                            content = result.read()
                            assert (result.status, result.getheader("Content-Type"), content) == (
                                200, mime, expected.encode() if method == "GET" else b""), (name, url, method, content)
                    client.request("GET", "/rename.html", headers={"Range": "bytes=1-3"})
                    result = client.getresponse()
                    assert result.status == 206 and result.read() == b"edi"
                    for url, public in [("/one%20two?a=%2F", "/one%20two/?a=%2F"),
                                        ("/assets/sub", "/assets/sub/"), ("/album", "/album/")]:
                        for method in ("HEAD", "GET"):
                            client.request(method, url, headers={"Host": "Gallery.Test.:9999"})
                            result = client.getresponse()
                            content = result.read()
                            assert result.status == 301, (name, url, result.status)
                            assert result.getheader("Location") == f"http://gallery.test:{port}{public}"
                            assert result.getheader("Content-Type") == "text/html"
                            if method == "HEAD":
                                assert content == b"" and int(result.getheader("Content-Length")) > 0
                            else:
                                assert b"301 Moved Permanently" in content and len(content) == int(result.getheader("Content-Length"))
                    client.request("GET", "/assets/missing")
                    result = client.getresponse()
                    assert result.status == 404
                    result.read()
                finally:
                    client.close()
    print(f"Matched {2 * len(cases) + 8} alias responses for prefix, exact and regex locations, including captured paths.")
