"""Rotate a certificate while a TLS download is paused, then reject a mismatched rotation."""
import argparse
from contextlib import closing
from http.client import HTTPResponse
from pathlib import Path
import os
import signal
import socket
import ssl
import subprocess
import tempfile
import time

from shutdown import BODY
from tls_http import keypair, running


def point(link, target):
    temporary = link.with_suffix(".next")
    temporary.symlink_to(target)
    temporary.replace(link)


def exercise(binary, name):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "html").mkdir()
        (base / "html/download").write_bytes(BODY)
        (base / "logs").mkdir()
        archive, live = base / "archive", base / "live"
        archive.mkdir()
        live.mkdir()
        pairs = [keypair(archive, label) for label in ("first", "second")]
        chain, key = live / "fullchain.pem", live / "privkey.pem"
        identities = [ssl.PEM_cert_to_DER_cert(cert.read_text()) for cert, _ in pairs]
        context = ssl.create_default_context(cafile=str(pairs[0][0]))
        context.load_verify_locations(cafile=str(pairs[1][0]))
        for link, target in zip((chain, key), pairs[0]):
            point(link, target)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        args = [str(binary), "-p", str(base) + "/", "-c", "site.conf"]
        (base / "site.conf").write_text(f"events {{}} http {{ server {{ listen 127.0.0.1:{port} ssl sndbuf=32k; "
                                        f"ssl_certificate {chain}; ssl_certificate_key {key}; root html; }} }}")

        def connect(paused=False):
            with socket.socket() as raw:
                raw.settimeout(8)
                if paused:
                    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                raw.connect(("127.0.0.1", port))
                return context.wrap_socket(raw, server_hostname="localhost")

        with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port):
            pid = int((base / "logs/nginx.pid").read_text())
            with connect(paused=True) as old:
                assert old.getpeercert(binary_form=True) == identities[0]
                old.sendall(b"GET /download HTTP/1.1\r\nHost: localhost\r\n\r\n")
                with closing(HTTPResponse(old)) as response:
                    response.begin()
                    assert response.status == 200 and response.read(1) == BODY[:1]
                    for link, target in zip((chain, key), pairs[1]):
                        point(link, target)
                    subprocess.run([*args, "-s", "reload"], check=True, capture_output=True, timeout=5)
                    deadline = time.monotonic() + 6
                    while True:
                        with connect() as fresh:
                            if fresh.getpeercert(binary_form=True) == identities[1]:
                                break
                        assert time.monotonic() < deadline, name
                        time.sleep(.02)
                    assert response.read() == BODY[1:]
            point(key, pairs[0][1])
            assert subprocess.run([*args, "-t"], capture_output=True, timeout=5).returncode != 0
            error_log = base / "logs/error.log"
            offset = error_log.stat().st_size
            os.kill(pid, signal.SIGHUP)
            deadline = time.monotonic() + 6
            expected = b"key values mismatch" if name == "nginx" else b"invalid certificate chain or private key"
            while expected not in error_log.read_bytes()[offset:]:
                assert time.monotonic() < deadline, (name, "missing reload diagnostic")
                time.sleep(.02)
            with connect() as fresh:
                assert fresh.getpeercert(binary_form=True) == identities[1]
            assert int((base / "logs/nginx.pid").read_text()) == pid
        print(f"{name}: rotated a symlinked certificate, drained all {len(BODY)} bytes and retained the last valid pair.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", required=True, type=Path)
    args = parser.parse_args()
    exercise(args.nginx.resolve(), "nginx")
    exercise(args.barbican.resolve(), "barbican")
