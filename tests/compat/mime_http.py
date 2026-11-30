"""Exercise the same included MIME tables and per-location policies on both servers."""
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

from conditional_http import response


def compare(nginx, barbican, running):
    fixture = Path(__file__).resolve().parents[1] / "configs/shared/mime.types"
    with tempfile.TemporaryDirectory(prefix="barbican-mime-") as tmp:
        prefix = Path(tmp)
        html = prefix / "html"
        html.mkdir()
        (prefix / "logs").mkdir()
        shutil.copyfile(fixture, prefix / "mime.types")
        (prefix / "extra.rows").write_text("application/x-part ext alt;\n")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        (prefix / "nginx.conf").write_text(f"""
events {{}}
http {{
    root html;
    server {{
        listen 127.0.0.1:{port};
        server_name inherited;
        location /files/ {{
            types {{ include extra.rows; }}
            types {{ application/x-earlier dup; }}
            types {{ application/x-later DUP; }}
            location /files/nested/ {{ default_type application/x-unknown; }}
            location /files/off/ {{ types {{}} }}
        }}
        location /directory/ {{ index book.css; }}
        location = /directory/book.css {{ types {{ application/x-index css; }} }}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name other;
        types {{ application/x-server SVG; }}
    }}
    default_type application/octet-stream;
    include mime.types;
}}
""")
        # This repository fixture contains a single literal table with whitespace-separated rows.
        table = fixture.read_text().split("{", 1)[1].rsplit("}", 1)[0]
        cases = []
        for row in table.split(";"):
            words = row.split()
            for ext in words[1:]:
                cases.append(("inherited", "/asset." + ext, words[0]))
        standard = len(cases)
        fallback = "application/octet-stream"
        cases += [
            ("inherited", "/bundle.min.CSS?v=.svg", "text/css"),
            ("inherited", "/encoded%2Ejson", "application/json"),
            ("inherited", "/.css", fallback), ("inherited", "/noext", fallback),
            ("inherited", "/ends.", fallback), ("inherited", "/folder.css/plain", fallback),
            ("inherited", "/files/file.ext", "application/x-part"),
            ("inherited", "/files/file.alt", "application/x-part"),
            ("inherited", "/files/nested/file.ALT", "application/x-part"),
            ("inherited", "/files/file.dup", "application/x-later"),
            ("inherited", "/files/nested/file.css", "application/x-unknown"),
            ("inherited", "/files/file.html", fallback),
            ("inherited", "/files/off/file.alt", fallback),
            ("inherited", "/files/off/file.html", fallback),
            ("inherited", "/directory/", "application/x-index"),
            ("other", "/asset.svg", "application/x-server"), ("other", "/asset.css", fallback),
        ]
        payload = bytes(range(96))
        for _, url, _ in cases + [("", "/index.html", "")]:
            path = url.split("?", 1)[0].replace("%2E", ".")
            f = html / (path.lstrip("/") + ("book.css" if path.endswith("/") else ""))
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(payload)

        common = ["-p", str(prefix) + "/", "-c", "nginx.conf"]
        reference = {}
        for binary, extra, name in [(nginx, ["-g", "daemon off; master_process off;"], "nginx"),
                                    (barbican, [], "barbican")]:
            checked = subprocess.run([binary, "-t", *common], capture_output=True, check=True, timeout=5)
            assert b"duplicate extension" in checked.stderr, (name, checked.stderr)
            actual = {}
            with running([binary, *common, *extra], port, name):
                for host, url, mime in cases:
                    result = response(port, "GET", url, {"Host": host}, 200)
                    assert (result[1]["content-type"], result[2]) == (mime, payload), (name, host, url, result)
                    actual[host, url] = result
                url = "/files/file.alt"
                tag = actual["inherited", url][1]["etag"]
                for method, headers, status in [
                    ("HEAD", {}, 200), ("GET", {"Range": "bytes=0-7"}, 206),
                    ("GET", {"Range": "bytes=2-5,20-24"}, 206),
                    ("GET", {"If-None-Match": tag}, 304),
                ]:
                    result = response(port, method, url, {"Host": "inherited", **headers}, status)
                    if headers.get("Range") == "bytes=2-5,20-24":
                        assert result[2].count(b"Content-Type: application/x-part\r\n") == 2
                    actual[method, tuple(headers.items())] = result
            if name == "nginx":
                reference = actual
            else:
                assert reference.keys() == actual.keys()
                for key, result in actual.items():
                    assert result == reference[key], (key, result, reference[key])
        print(f"Matched {len(reference)} MIME responses including all {standard} extensions in the corpus table.")
