"""Compare listener header deadlines with nginx over plain HTTP, TLS and ALPN h2."""
import argparse
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time

from client_body_size import ports, process


def read_all(conn):
    data = bytearray()
    while chunk := conn.recv(8192):
        data.extend(chunk)
    return bytes(data)


def run(args):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        base = Path(tmp).resolve()
        (base / "html").mkdir()
        (base / "logs").mkdir()
        port, tls = ports(2)
        cert, key = base/"cert.pem", base/"key.pem"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                        "-subj", "/CN=one.test", "-addext", "subjectAltName=DNS:one.test",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        config = base/"main.conf"
        src = f"""events {{}} http {{ root html; client_header_timeout 700ms;
          server {{ listen 127.0.0.1:{port}; server_name one.test; location / {{ return 200 ok; }} }}
          server {{ listen 127.0.0.1:{port}; server_name two.test; return 200 two; }}
          server {{ listen 127.0.0.1:{tls} ssl; server_name one.test; http2 on;
            client_header_timeout 1300ms; ssl_certificate "{cert}"; ssl_certificate_key "{key}"; return 200 ok; }}
        }}"""
        config.write_text(src)
        common = ["-p", str(base)+"/", "-c", config]
        for binary, extra in [(args.nginx, ["-g", "daemon off;"]), (args.barbican, [])]:
            with process([binary,*common,*extra], port, base/"daemon.log", dict(os.environ)):
                for proto, seconds in [("plain",0.7), ("http/1.1",1.3), ("h2",1.3)]:
                    with socket.create_connection(("127.0.0.1", port if proto=="plain" else tls), timeout=4) as raw:
                        if proto=="plain":
                            conn = raw
                        else:
                            context = ssl.create_default_context(cafile=str(cert))
                            context.set_alpn_protocols([proto])
                            conn = context.wrap_socket(raw, server_hostname="one.test")
                            assert conn.selected_alpn_protocol() == proto
                        with conn:
                            started = time.monotonic()
                            if proto != "h2":
                                conn.sendall(b"GET / HTTP/1.1\r\nHost: one.test\r\nX-Test: ")
                            else:
                                conn.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+bytes.fromhex("000000040000000000"))
                            response = read_all(conn)
                            elapsed = time.monotonic()-started
                            assert seconds*0.7 < elapsed < seconds+0.6, (binary, proto, elapsed)
                            if proto != "h2":
                                assert response == b"", (binary, proto, response)
                with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
                    client.sendall(b"GET / HTTP/1.1\r\n")
                    time.sleep(0.1)
                    client.sendall(b"Host: two.test\r\nConnection: close\r\n\r\n")
                    assert read_all(client).endswith(b"two")
        for changed in [src.replace("server_name two.test;", "server_name two.test; client_header_timeout 1s;"),
                        src.replace("location / {", "location / { client_header_timeout 1s;"),
                        src.replace("700ms","30s")]:
            config.write_text(changed)
            checked = subprocess.run([args.barbican,*common,"-t"], capture_output=True)
            assert checked.returncode and b"client_header_timeout" in checked.stderr, checked.stderr
    print("Both servers enforced plain HTTP and TLS header deadlines, including the first HTTP/2 request; the healthy shared host responded.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx", "barbican"):
        parser.add_argument("--"+name, type=Path, required=True)
    run(parser.parse_args())
