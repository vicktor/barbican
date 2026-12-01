"""Compare verified HTTP/1 connections on a TLS listener with nginx."""
import argparse
from contextlib import contextmanager, closing
from http.client import HTTPSConnection
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time


def keypair(directory, name, rsa=False):
    key, cert = (directory / (name + suffix) for suffix in (".key", ".pem"))
    algorithm = ["-newkey", "rsa:2048"] if rsa else ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    subprocess.run(["openssl", "req", "-x509", *algorithm, "-nodes", "-days", "1",
                    "-subj", f"/CN={name}.test", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    return cert, key


@contextmanager
def running(args, port):
    with subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(process.stderr.read().decode())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.2):
                        break
                except ConnectionRefusedError:
                    time.sleep(.02)
            else:
                raise TimeoutError("TLS listener did not start")
            yield
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()


def exercise(binary, name):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "logs").mkdir()
        (base / "html/nested").mkdir(parents=True)
        (base / "html/index.html").write_bytes(b"served over TLS\n")
        cert, key = keypair(base, "site")
        _, wrong = keypair(base, "other")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        args = [str(binary), "-p", str(base) + "/", "-c", "site.conf"]
        config = base / "site.conf"

        def write(key_path):
            config.write_text(f"events {{}} http {{ server {{ listen 127.0.0.1:{port} ssl; root html; "
                              f"ssl_certificate {cert}; ssl_certificate_key {key_path}; "
                              "location = /scheme { return 200 $scheme; } } }")

        for key_path, valid in ((wrong, False), (base / "missing.key", False), (key, True)):
            write(key_path)
            result = subprocess.run([*args, "-t"], capture_output=True, timeout=5)
            assert (result.returncode == 0) == valid, (name, key_path.name, result.stderr)
        with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                context = ssl.create_default_context(cafile=str(cert))
                context.minimum_version = context.maximum_version = version
                context.set_alpn_protocols(["http/1.1"])
                with closing(HTTPSConnection("127.0.0.1", port, context=context, timeout=5)) as client:
                    client.connect()
                    assert client.sock.selected_alpn_protocol() == "http/1.1"
                    original = client.sock
                    for method in ("GET", "HEAD", "GET"):
                        client.request(method, "/")
                        response = client.getresponse()
                        assert response.status == 200 and client.sock is original
                        assert response.read() == (b"" if method == "HEAD" else b"served over TLS\n")
                    client.request("GET", "/scheme")
                    scheme = client.getresponse()
                    assert scheme.status == 200 and scheme.read() == b"https"
                    client.request("GET", "/nested")
                    moved = client.getresponse()
                    assert moved.status == 301 and moved.getheader("Location") == f"https://127.0.0.1:{port}/nested/"
                    moved.read()
        print(f"{name}: verified certificate checks, TLS 1.2/1.3, ALPN, keep-alive and HTTPS redirects.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx.resolve(), "nginx")
    if args.barbican:
        exercise(args.barbican.resolve(), "barbican")
