#!/usr/bin/env python3
"""Serve the same files and configuration through nginx and Barbican over loopback."""
import argparse
import shutil
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from alias_http import compare as compare_alias
from access_log import compare as compare_access_log
from mime_http import compare as compare_mime
from error_log import compare as compare_error_logs
from error_page import compare as compare_error_pages
from return_http import compare as compare_return
from try_files import compare as compare_try_files
from shutdown import compare as compare_shutdown
from listen_endpoints import compare as compare_endpoints
from listen_backlog import compare as compare_listen_backlog
from index_http import compare as compare_indexes
from reload import compare as compare_reload
from reopen import compare as compare_reopen
from routing_http import compare as compare_routing
from conditional_http import collect as conditional_cases

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples/static"
INDEX = (EXAMPLE / "html/index.html").read_bytes()
BINARY = bytes(range(256))
PHOTO_PATHS = sorted((EXAMPLE / "html/archivo").glob("*.jpg"))
CASES = [
    ("GET", "/", INDEX, "text/html"),
    ("GET", "/index.html?version=1", INDEX, "text/html"),
    ("HEAD", "/index.html", INDEX, "text/html"),
    ("GET", "/nested/", BINARY, "text/html"),
    ("GET", "/page.HTML", INDEX, "text/html"),
    ("GET", "/photo.jpg", BINARY, "image/jpeg"),
    ("GET", "/icon.gif", BINARY, "image/gif"),
    ("GET", "/notes%20file.dat", BINARY, "application/octet-stream"),
    ("HEAD", "/notes%20file.dat", BINARY, "application/octet-stream"),
    ("GET", "/empty", b"", "application/octet-stream"),
    *(("GET", "/archivo/" + photo.name, photo.read_bytes(), "image/jpeg") for photo in PHOTO_PATHS),
]


def fetch(port, method, path):
    conn = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, path)
        response = conn.getresponse()
        return response.status, response.headers, response.read()
    finally:
        conn.close()


@contextmanager
def running(args, port, expected_server, output=None):
    with (output.open("w+b") if output else tempfile.TemporaryFile()) as log:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(f"{args[0]} exited during startup: {log.read()!r}")
                try:
                    status, headers, _ = fetch(port, "HEAD", "/")
                except (ConnectionRefusedError, ConnectionResetError):
                    time.sleep(0.025)
                    continue
                assert status == 200 and headers["Server"].lower().startswith(expected_server), headers
                break
            else:
                raise RuntimeError(f"{args[0]} failed to become ready")
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def check_header_limit(port, server):
    for count in (64, 65):
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", "localhost")
            for number in range(1, count):
                conn.putheader(f"X-Field-{number}", "v")
            conn.endheaders()
            response = conn.getresponse()
            expected = 431 if server == "barbican" and count == 65 else 200
            assert response.status == expected, (server, count, response.status)
            body = response.read()
            if expected == 200:
                assert body == INDEX
        finally:
            conn.close()


def check_reuse(port):
    conn = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.connect()
        original = conn.sock
        for method, path, status in [("GET", "/", 200), ("HEAD", "/index.html", 200),
                                     ("GET", "/missing.html", 404), ("GET", "/", 200)]:
            conn.request(method, path)
            response = conn.getresponse()
            body = response.read()
            assert response.status == status and conn.sock is original
            if status == 200:
                assert body == (INDEX if method == "GET" else b"")
        conn.request("GET", "/", headers={"Connection": "close"})
        response = conn.getresponse()
        assert response.read() == INDEX and response.will_close
        assert conn.sock is None
    finally:
        conn.close()
    # Stalled headers and an early disconnect on sibling sockets must not
    # delay another client, even while the generation is accepting connections.
    with socket.create_connection(("127.0.0.1", port), timeout=3) as stalled:
        stalled.sendall(b"GET / HTTP/1.1\r\nHost:")
        with socket.create_connection(("127.0.0.1", port), timeout=3):
            assert fetch(port, "GET", "/")[2] == INDEX
        assert fetch(port, "GET", "/")[2] == INDEX
        stalled.sendall(b" localhost\r\nConnection: close\r\n\r\n")
        with stalled.makefile("rb") as wire:
            head, body = wire.read().split(b"\r\n\r\n", 1)
            assert head.startswith(b"HTTP/1.1 200 ") and body == INDEX
    # Two ordinary requests in one write exercise buffered next-request bytes.
    with socket.create_connection(("127.0.0.1", port), timeout=3) as stream:
        stream.sendall(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n"
                       b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        with stream.makefile("rb") as wire:
            for _ in range(2):
                assert wire.readline().startswith(b"HTTP/1.1 200 ")
                while True:
                    line = wire.readline()
                    assert line
                    if line == b"\r\n":
                        break
            assert wire.read() == INDEX

    # Both servers close at the default request-count boundary.
    conn = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.connect()
        original = conn.sock
        for number in range(1, 1001):
            assert conn.sock is original
            conn.request("HEAD", "/")
            response = conn.getresponse()
            assert response.status == 200 and response.read() == b""
            assert response.will_close == (number == 1000)
    finally:
        conn.close()


def compare(nginx, barbican):
    with tempfile.TemporaryDirectory(prefix="barbican-static-") as temp:
        prefix = Path(temp)
        html = prefix / "html"
        (html / "nested").mkdir(parents=True)
        shutil.copytree(EXAMPLE / "html/archivo", html / "archivo")
        (prefix / "logs").mkdir()
        for name, content in {
            "index.html": INDEX, "nested/index.html": BINARY, "page.HTML": INDEX,
            "photo.jpg": BINARY, "icon.gif": BINARY, "notes file.dat": BINARY, "empty": b"",
        }.items():
            (html / name).write_bytes(content)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        conf = prefix / "nginx.conf"
        example = (EXAMPLE / "nginx.conf").read_text().replace(":18081;", f":{port};")
        for directory, files in [
            ("inherited", {"home.dat": b"http index", "check.dat": b"http root"}),
            ("overridden", {"custom.bin": b"server index", "check.dat": b"server root"}),
        ]:
            (prefix / directory).mkdir()
            for name, content in files.items():
                (prefix / directory / name).write_bytes(content)
        listen = f"listen 127.0.0.1:{port};"
        inherited = "root inherited; index home.dat; default_type application/x-inherited;"
        overridden = "root overridden; index custom.bin; default_type application/x-overridden;"
        scenarios = [
            (example, CASES),
            (
                f"events {{}} http {{ server {{ {listen} }} {inherited} }}",
                [
                    ("GET", "/", b"http index", "application/x-inherited"),
                    ("GET", "/check.dat", b"http root", "application/x-inherited"),
                ],
            ),
            (
                f"events {{}} http {{ {inherited} server {{ {listen} {overridden} }} }}",
                [
                    ("GET", "/", b"server index", "application/x-overridden"),
                    ("GET", "/check.dat", b"server root", "application/x-overridden"),
                ],
            ),
            (
                f"events {{}} http {{ server {{ {listen} root html; }} }}",
                [
                    ("GET", "/", INDEX, "text/html"),
                    ("GET", "/notes%20file.dat", BINARY, "text/plain"),
                ],
            ),
        ]
        common = ["-p", str(prefix) + "/", "-c", str(conf)]
        reference = {}
        for config_text, cases in scenarios:
            conf.write_text(config_text)
            for binary, extra, server in [(nginx, ["-g", "daemon off; master_process off;"], "nginx"),
                                          (barbican, [], "barbican")]:
                subprocess.run([binary, "-t", *common], check=True, capture_output=True, timeout=10)
                with running([binary, *common, *extra], port, server):
                    for method, path, content, content_type in cases:
                        status, headers, body = fetch(port, method, path)
                        assert status == 200, (server, method, path, status)
                        assert headers["Content-Type"] == content_type, (server, path, headers)
                        assert int(headers["Content-Length"]) == len(content), (server, path, headers)
                        assert body == (b"" if method == "HEAD" else content), (server, method, path)
                    if config_text == example:
                        observed = conditional_cases(port, html)
                        if server == "nginx":
                            reference = observed
                        else:
                            assert observed.keys() == reference.keys()
                            for key, actual in observed.items():
                                assert actual == reference[key], (key, actual, reference[key])
                        check_header_limit(port, server)
                        check_reuse(port)
                        assert fetch(port, "GET", "/missing.html")[0] == 404
                        (html / "index.html").write_bytes(b"changed on disk\n")
                        assert fetch(port, "GET", "/")[2] == b"changed on disk\n"
                        (html / "index.html").write_bytes(INDEX)
        print(f"Matched {len(reference)} range and conditional responses against nginx.")
        print(f"Passed {sum(len(cases) for _, cases in scenarios) + 2} static HTTP cases "
              f"across {len(scenarios)} configurations on both nginx and Barbican.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True)
    parser.add_argument("--barbican", default=str(ROOT / "target/debug/barbican"))
    opts = parser.parse_args()
    compare(opts.nginx, opts.barbican)
    compare_routing(opts.nginx, opts.barbican, running)
    compare_mime(opts.nginx, opts.barbican, running)
    compare_access_log(opts.nginx, opts.barbican, running)
    compare_reopen(opts.nginx, opts.barbican, running)
    compare_shutdown(opts.nginx, opts.barbican, running)
    compare_listen_backlog(opts.nginx, opts.barbican, running)
    compare_endpoints(opts.nginx, opts.barbican, running)
    compare_indexes(opts.nginx, opts.barbican, running)
    compare_reload(opts.nginx, opts.barbican, running)
    compare_alias(opts.nginx, opts.barbican, running)
    compare_try_files(opts.nginx, opts.barbican, running)
    compare_return(opts.nginx, opts.barbican, running)
    compare_error_pages(opts.nginx, opts.barbican, running)
    compare_error_logs(opts.nginx, opts.barbican, running)
