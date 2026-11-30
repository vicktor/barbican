"""Signal both daemons while a client holds the receive window of a download closed."""
from contextlib import closing
from http.client import HTTPResponse
from pathlib import Path
import socket
import subprocess
import tempfile
import time

BODY = bytes(range(256)) * 4096


def download(port):
    sock = socket.socket()
    try:
        # Set the window before the handshake so it applies to the whole transfer.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        sock.settimeout(8)
        sock.connect(("127.0.0.1", port))
        sock.sendall(b"GET /download HTTP/1.1\r\nHost: localhost\r\n\r\n")
        response = HTTPResponse(sock)
        response.begin()
        assert response.status == 200 and response.length == len(BODY)
        assert response.read(1) == BODY[:1]
        return sock, response
    except BaseException:
        sock.close()
        raise


def closed_listener(port):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                pass
        except ConnectionRefusedError:
            return
        except ConnectionResetError:
            pass  # The socket closed during the handshake. Confirm refusal on the next attempt.
        time.sleep(.01)
    raise AssertionError("listener still accepts new clients")


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-shutdown-") as tmp:
        prefix = Path(tmp)
        (prefix / "logs").mkdir()
        (prefix / "html").mkdir()
        (prefix / "html/index.html").write_bytes(b"ready")
        (prefix / "html/download").write_bytes(BODY)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        (prefix / "site.conf").write_text(f"events {{}} http {{ server {{ listen 127.0.0.1:{port} sndbuf=32k; root html; }} }}")
        for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
            args = [binary, "-p", str(prefix) + "/", "-c", "site.conf"]
            start = args + (["-g", "daemon off;"] if name == "nginx" else [])
            for command in ("stop", "quit"):
                with running(start, port, name) as process:
                    sock, response = download(port)
                    with sock, closing(response), socket.create_connection(("127.0.0.1", port)) as idle:
                        idle.settimeout(3)
                        idle.sendall(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        with HTTPResponse(idle, method="HEAD") as ready:
                            ready.begin()
                            assert ready.status == 200 and ready.read() == b""
                        subprocess.run(args + ["-s", command], check=True, capture_output=True, timeout=3)
                        closed_listener(port)
                        assert idle.recv(1) == b""
                        if command == "stop":
                            assert process.wait(timeout=3) == 0
                        else:
                            assert process.poll() is None, (name, "download finished before quit")
                        received = bytearray(BODY[:1])
                        try:
                            while chunk := response.read(65536):
                                received.extend(chunk)
                        except ConnectionResetError:
                            pass
                        assert received == BODY[:len(received)]
                        assert (len(received) == len(BODY)) == (command == "quit"), (name, command, len(received))
                        assert process.wait(timeout=3) == 0
                        assert not (prefix / "logs/nginx.pid").exists()
                        print(f"{name} {command}: {len(received)}/{len(BODY)} download bytes")
