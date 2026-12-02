"""Compare client read deadlines and access logs on an isolated loopback listener."""
import argparse
import os
from pathlib import Path
import socket
import tempfile
import threading
import time

from client_body_size import Echo, ThreadingHTTPServer, ports, process


def upload(port, host, path, gaps):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.sendall(f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\nConnection: close\r\n\r\na".encode())
        for byte, gap in zip(b"bcd", gaps):
            time.sleep(gap)
            client.sendall(bytes([byte]))
        response = bytearray()
        while chunk := client.recv(8192):
            response.extend(chunk)
        return bytes(response)


def run(args):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Echo) as upstream:
        base = Path(tmp).resolve()
        (base / "logs").mkdir()
        (base / "html").mkdir()
        port, = ports(1)
        origin = f"http://127.0.0.1:{upstream.server_port}"
        config = base / "main.conf"
        config.write_text(f"""events {{}} http {{ root html; client_body_timeout 2s;
          server {{ listen 127.0.0.1:{port}; server_name one.test; client_body_timeout 900ms;
            location / {{ proxy_pass {origin}; }}
            location /slow {{ client_body_timeout 2s; proxy_pass {origin}; }}
 }}
          server {{ listen 127.0.0.1:{port}; server_name two.test;
            location / {{ proxy_pass {origin}; }} }}
        }}""")
        worker = threading.Thread(target=upstream.serve_forever)
        worker.start()
        try:
            for binary, extra in [(args.nginx, ["-g", "daemon off;"]), (args.barbican, [])]:
                upstream.observed = []
                log = base / "logs/access.log"
                log.unlink(missing_ok=True)
                with process([binary, "-p", str(base)+"/", "-c", config, *extra], port, base/"daemon.log", dict(os.environ)):
                    started = time.monotonic()
                    assert upload(port, "one.test", "/stall", []) == b"", binary
                    elapsed = time.monotonic() - started
                    assert 0.65 < elapsed < 1.65, (binary, elapsed)
                    for host, path, delays in [
                        ("one.test", "/progress", [0.4]*3),
                        ("one.test", "/slow", [1.1,0,0]),
                        ("two.test", "/inherited", [1.1,0,0]),
                    ]:
                        response = upload(port, host, path, delays)
                        assert response.startswith(b"HTTP/1.1 200") and response.endswith(b"abcd"), (binary, path, response)
                assert [(path, b"abcd") for path in ["/progress", "/slow", "/inherited"]] == upstream.observed
                assert '"POST /stall HTTP/1.1" 408 0 ' in log.read_text(), (binary,log.read_text())
        finally:
            upstream.shutdown()
            worker.join()
    print("Both servers silently closed the stalled upload, logged 408 and forwarded all three progressing uploads intact.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx", "barbican"):
        parser.add_argument("--"+name, type=Path, required=True)
    run(parser.parse_args())
