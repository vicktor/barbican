"""Reconfigure a live foreground process and prove failed preparation preserves service."""
from contextlib import ExitStack, closing
from http.client import HTTPConnection, HTTPResponse
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

from shutdown import BODY, closed_listener, download


def until(predicate, message):
    deadline = time.monotonic() + 8
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError(message)
        time.sleep(.02)


def fetch(port):
    conn = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/")
        response = conn.getresponse()
        assert response.status == 200
        return response.read()
    finally:
        conn.close()


def wait_for_root(port, root, name):
    def switched():
        try:
            return fetch(port) == root
        except ConnectionResetError:
            # A retiring nginx worker can close a newly accepted probe during HUP.
            # The separately held download must still complete without reconnecting.
            if name != "nginx":
                raise
            return False

    until(switched, f"{name} did not serve the new root on port {port}")


def downloads_across_reload(port, activate, server):
    """Hold verified response bodies open until a fresh client sees the new root."""
    with ExitStack() as stack:
        responses = []
        for _ in range(8):
            sock, response = download(port)
            stack.enter_context(sock)
            responses.append(stack.enter_context(closing(response)))
        activate()
        wait_for_root(port, b"new", server)
        for response in responses:
            assert response.read() == BODY[1:], "in-flight download changed or was truncated"


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-reload-") as tmp:
        prefix = Path(tmp)
        (prefix / "logs").mkdir()
        for root in ("old", "new"):
            (prefix / root).mkdir()
            (prefix / root / "index.html").write_bytes(root.encode())
        (prefix / "old/download").write_bytes(BODY)
        (prefix / "site.conf").write_text("error_log stderr notice; events {} http { include site.inc; }")
        config = prefix / "site.inc"
        # Reserve distinct ports before either daemon starts.
        with socket.socket() as first, socket.socket() as second:
            for sock in (first, second):
                sock.bind(("127.0.0.1", 0))
            port, other = (sock.getsockname()[1] for sock in (first, second))

        def write(root, listen, log="logs/site.log"):
            config.write_text(f"server {{ listen 127.0.0.1:{listen} sndbuf=32k; root {root}; access_log {log}; }}")

        for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
            write("old", port)
            args = [binary, "-p", str(prefix) + "/", "-c", "site.conf"]
            start = args + (["-g", "daemon off;"] if name == "nginx" else [])
            output = prefix / "process.log"
            with running(start, port, name, output) as process:
                pidfile = prefix / "logs/nginx.pid"
                pid = pidfile.read_bytes()
                assert int(pid) == process.pid

                def reload_cli():
                    subprocess.run(args + ["-s", "reload"], check=True, capture_output=True, timeout=3)

                # Accept an idle socket before the downloads confirm admission on the listener.
                with socket.create_connection(("127.0.0.1", port), timeout=3) as fresh:
                    def activate():
                        write("new", port)
                        reload_cli()

                    downloads_across_reload(port, activate, name)
                    if name == "barbican":
                        fresh.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        with HTTPResponse(fresh) as first:
                            first.begin()
                            assert first.status == 200 and first.read() == b"old"
                        assert fresh.recv(1) == b""
                for invalid in ("parse", "log"):
                    marker = "bad_reload_directive" if invalid == "parse" else "unavailable-dir"
                    if invalid == "parse":
                        config.write_text(marker + ";")
                    else:
                        write("old", port, marker + "/access.log")
                    process.send_signal(signal.SIGHUP)
                    until(lambda: marker.encode() in output.read_bytes(), (name, invalid, output))
                    assert fetch(port) == b"new" and pidfile.read_bytes() == pid

                with socket.socket() as occupied:
                    occupied.bind(("127.0.0.1", other))
                    occupied.listen()
                    write("old", other)
                    reload_cli()
                    until(lambda: b"Address already in use" in output.read_bytes(), "missing bind diagnostic")
                    assert fetch(port) == b"new"
                    if name == "nginx":
                        until(lambda: b"still could not bind" in output.read_bytes(), "nginx bind retries")
                reload_cli()
                def moved():
                    try:
                        return fetch(other) == b"old"
                    except ConnectionRefusedError:
                        return False
                until(moved, "new listener failed to serve")
                closed_listener(port)
                assert pidfile.read_bytes() == pid and process.poll() is None
            assert not pidfile.exists()
    print("Matched nginx reload during eight simultaneous downloads, failed parse/log/bind rollback and listener migration.")
