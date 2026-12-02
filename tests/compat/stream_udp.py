"""Exercise UDP message boundaries, replies, client affinity and timeout against nginx."""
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


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        message, sock = self.request
        address = self.client_address
        for tag in (b"A", b"B"):
            sock.sendto(tag + address[1].to_bytes(2, "big") + message, address)


def exercise(binary, nginx):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (base/"logs").mkdir()
        server = stack.enter_context(socketserver.UDPServer(("127.0.0.1", 0), Origin))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
        listen, forbidden = port(), port()
        upstream = server.server_address[1]
        conf = base/"barbican.conf"
        pid = base/"logs/test.pid"
        conf.write_text(f"""events {{}} error_log stderr; pid {pid}; stream {{
            limit_conn_zone $binary_remote_addr zone=datagrams:1m;
            limit_conn datagrams 2;
            proxy_timeout 300ms;
            server {{ listen 127.0.0.1:{listen} udp; proxy_pass 127.0.0.1:{upstream}; }}
            server {{ listen 127.0.0.1:{forbidden} udp; deny all; proxy_pass 127.0.0.1:{upstream}; }}
        }}""")
        args = [binary, "-p", str(base)+"/", "-c", conf]
        check = subprocess.run([*args, "-t"], capture_output=True)
        assert not check.returncode, check.stderr
        proc = subprocess.Popen(args + (["-g", "daemon off;"] if nginx else []), stderr=subprocess.PIPE)
        try:
            for _ in range(150):
                if pid.exists() and pid.stat().st_size:
                    break
                assert proc.poll() is None, proc.stderr.read()
                time.sleep(.02)
            def client(address):
                sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                sock.connect(("127.0.0.1", address))
                sock.settimeout(2)
                return sock
            def exchange(sock, msg):
                sock.send(msg)
                sequence = []
                for tag in (b"A", b"B"):
                    data = sock.recv(16384)
                    assert data[:1] == tag and data[3:] == msg
                    sequence.append(int.from_bytes(data[1:3], "big"))
                assert sequence[0] == sequence[1]
                return sequence[0]
            a, b = client(listen), client(listen)
            origin_a = exchange(a, b"one")
            origin_b = exchange(b, b"two")
            assert origin_a != origin_b
            assert exchange(a, bytes(range(256))*32) == origin_a
            assert exchange(b, b"three") == origin_b
            excess = client(listen)
            excess.settimeout(.1)
            excess.send(b"over capacity")
            try:
                excess.recv(4096)
            except TimeoutError:
                pass
            else:
                raise AssertionError("third UDP session exceeded the connection zone")
            time.sleep(.55)
            assert exchange(a, b"after timeout") != origin_a
            blocked = client(forbidden)
            blocked.settimeout(.3)
            blocked.send(b"denied")
            try:
                blocked.recv(99)
            except TimeoutError:
                pass
            else:
                raise AssertionError("access rule admitted a datagram")
        finally:
            proc.terminate()
            proc.communicate(timeout=5)
        print(f"{binary.name}: UDP-only startup, two clients, multiple replies, binary datagrams, idle expiry and denial passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx","barbican"):
        parser.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    exercise(args.nginx, True)
    exercise(args.barbican, False)
