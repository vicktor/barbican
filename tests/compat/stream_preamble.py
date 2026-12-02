"""Compare received PROXY v1/v2 and generated PROXY v1 before ordinary stream payloads."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import socket
import socketserver
import struct
import tempfile
import threading

from php_fpm import port
from tls_http import running
from stream_tcp import receive


class Origin(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(128)
        self.server.headers.append(line)
        self.wfile.write(self.rfile.read(3200))


def exercise(binary, nginx):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (base/"logs").mkdir()
        server = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0), Origin))
        server.headers = []
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
        listen = port()
        (base/"test.conf").write_text(f"""events {{}} error_log stderr; stream {{
            proxy_protocol on; server {{listen 127.0.0.1:{listen} proxy_protocol;
            ssl_preread on; proxy_pass 127.0.0.1:{server.server_address[1]}; }} }}""")
        args = [binary, "-p", str(base)+"/", "-c", "test.conf"]
        first = b"PROXY TCP4 192.0.2.1 192.0.2.2 1111 2222\r\n"
        second = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c"+socket.inet_aton("192.0.2.1")+socket.inet_aton("192.0.2.2")+struct.pack("!HH",1111,2222)
        payload = b"test"*800
        with running(args + (["-g","daemon off;"] if nginx else []),listen):
            for header in (first, second):
                with socket.create_connection(("127.0.0.1", listen), timeout=3) as c:
                    local = c.getsockname()[1]
                    c.sendall(header+payload)
                    assert receive(c,len(payload)) == payload
                    assert server.headers[-1] == f"PROXY TCP4 127.0.0.1 127.0.0.1 {local} {listen}\r\n".encode()
        assert len(server.headers) == 2
        print(f"{binary.name}: both incoming preambles preserved payloads and conveyed transport endpoints upstream")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx","barbican"):
        parser.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    exercise(args.nginx, True)
    exercise(args.barbican, False)
