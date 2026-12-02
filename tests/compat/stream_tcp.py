"""Compare dedicated TCP stream listeners in isolation and alongside an HTTP site."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

from php_fpm import port
from tls_http import running
from static_http import fetch


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(self.server.tag)
        while chunk := self.request.recv(65536):
            self.request.sendall(chunk)


def receive(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size-len(data))
        assert chunk, "unexpected EOF"
        data.extend(chunk)
    return bytes(data)


def exercise(binary, nginx):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (base / "logs").mkdir()
        (base / "index.html").write_bytes(b"web")
        conf = base / "site.conf"
        peers = []
        for tag in (b"A", b"B"):
            server = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo))
            server.tag = tag
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            peers.append(server.server_address[1])
        tcp, web, denied, limited = port(), port(), port(), port()
        def config(peer, mixed):
            http = f"http {{ server {{ listen 127.0.0.1:{web}; root .; }} }}" if mixed else ""
            return f"""events {{}} error_log stderr; {http}
            stream {{
                limit_conn_zone $binary_remote_addr zone=clients:1m;
                deny all;
                proxy_connect_timeout 1s;
                server {{ listen 127.0.0.1:{tcp}; allow 127.0.0.1; proxy_timeout 1s;
                          proxy_pass 127.0.0.1:{peer}; }}
                server {{ listen 127.0.0.1:{limited}; allow 127.0.0.1; limit_conn clients 1; proxy_pass 127.0.0.1:{peer}; }}
                server {{ listen 127.0.0.1:{denied}; proxy_pass 127.0.0.1:{peer}; }}
            }}"""
        conf.write_text(config(peers[0], False))
        args = [binary, "-p", str(base)+"/", "-c", conf]
        subprocess.run([*args, "-t"], check=True, capture_output=True)
        args_run = [*args, "-g", "daemon off;"] if nginx else args
        def connect(n):
            return socket.create_connection(("127.0.0.1", n), timeout=3)
        with running(args_run, tcp), connect(tcp) as original:
            assert receive(original, 1) == b"A"
            payload = bytes(range(256))*1024
            original.sendall(payload)
            assert receive(original, len(payload)) == payload
            with connect(denied) as blocked:
                assert blocked.recv(1) == b""
            held = connect(limited)
            stack.callback(held.close)
            assert receive(held, 1) == b"A"
            with connect(limited) as excess:
                assert excess.recv(1) == b""
            conf.write_text(config(peers[1], True))
            subprocess.run([*args, "-s", "reload"], check=True, capture_output=True)
            for _ in range(75):
                with connect(tcp) as new:
                    if receive(new, 1) == b"B":
                        break
                time.sleep(.02)
            else:
                raise AssertionError("reload did not publish the new origin")
            with connect(limited) as excess:
                assert excess.recv(1) == b""
            held.close()
            for _ in range(50):
                with connect(limited) as free:
                    if free.recv(1) == b"B":
                        break
                time.sleep(.02)
            else:
                raise AssertionError("completed stream retained the connection slot")
            original.sendall(b"old")
            assert receive(original, 3) == b"old"
            assert fetch(web, "GET", "/")[2] == b"web"
            # nginx workers overlap during reload. Measure idle expiry on a
            # connection whose greeting identifies the new generation.
            for _ in range(75):
                with connect(tcp) as idle:
                    if receive(idle, 1) == b"B":
                        assert idle.recv(1) == b""
                        break
                time.sleep(.02)
            else:
                raise AssertionError("no new-generation stream for idle timeout")
        print(f"{binary.name}: stream-only and mixed HTTP, binary echo, access, idle timeout and live reload passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx", "barbican"):
        parser.add_argument("--"+name, type=Path, required=True)
    opts = parser.parse_args()
    exercise(opts.nginx, True)
    exercise(opts.barbican, False)
