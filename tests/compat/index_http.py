"""Verify ordered directory indexes and internal location selection against nginx."""
from http.client import HTTPConnection
from pathlib import Path
import socket
import tempfile


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-index-") as tmp:
        prefix = Path(tmp)
        html = prefix / "html"
        (prefix / "logs").mkdir()
        for directory in ("both", "later", "dir/one.html", "empty", "alias-target", "repeat", "remap", "probe"):
            (html / directory).mkdir(parents=True)
        for file in ("one.html", "both/two.css", "later/two.css", "dir/two.css", "repeat/last.txt",
                     "repeat/one.html", "alias-target/two.css", "remap/two.css", "probe/two.css"):
            (html / file).write_text(file)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        (prefix / "site.conf").write_text(f"""
events {{}}
http {{
    index one.html two.css;
    types {{ text/html html; text/css css; text/plain txt; }}
    server {{
        listen 127.0.0.1:{port};
        root html;
        location /alias/ {{ alias "{html}/alias-target/"; }}
        location /repeat/ {{ index absent; index last.txt; }}
        location = /remap/two.css {{ return 200 "$uri?$args"; }}
        location /probe/ {{ try_files $uri $uri/ =404; }}
    }}
}}
""")
        results = []
        for name, binary in (("nginx", nginx), ("barbican", barbican)):
            first = html / "both/one.html"
            first.write_text("first choice")
            args = [binary, "-p", str(prefix) + "/", "-c", "site.conf"]
            if name == "nginx":
                args += ["-g", "daemon off;"]
            observed = []
            with running(args, port, name):
                client = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    for path, code, body in [
                            ("/both/", 200, b"first choice"), ("/later/", 200, b"later/two.css"),
                            ("/repeat/", 200, b"repeat/last.txt"), ("/alias/", 200, b"alias-target/two.css"),
                            ("/probe/", 200, b"probe/two.css"), ("/remap/?a=1", 200, b"/remap/two.css?a=1"),
                            ("/empty/", 403, None), ("/missing/", 404, None), ("/dir/?v=2", 301, None),
                            ("/both/?after=unlink", 200, b"both/two.css")]:
                        if path.endswith("after=unlink"):
                            first.unlink()
                        for method in ("GET", "HEAD"):
                            client.request(method, path)
                            reply = client.getresponse()
                            content = reply.read()
                            assert reply.status == code, (name, method, path, reply.status)
                            if method == "HEAD" or code == 200:
                                assert content == (b"" if method == "HEAD" else body), (name, method, path)
                            location = reply.getheader("Location")
                            if code == 301:
                                assert location == f"http://127.0.0.1:{port}/dir/one.html/?v=2"
                            observed.append((code, location, reply.getheader("Content-Type") if code == 200 else None))
                finally:
                    client.close()
            results.append(observed)
        assert results[0] == results[1], results
        print(f"Matched {len(results[0])} ordered index responses against nginx.")
