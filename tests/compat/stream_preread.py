"""Verify SNI passthrough using two origins with distinct keys and a plaintext fallback."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading

from php_fpm import port
from tls_http import running
from stream_tcp import receive


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        raw = self.request
        if raw.recv(1, socket.MSG_PEEK) != b"\x16":
            self.request.sendall(self.server.tag + self.request.recv(5))
            return
        with self.server.tls.wrap_socket(raw, server_side=True) as tls:
            assert receive(tls, 4) == b"test"
            tls.sendall(self.server.tag + b"test")


def exercise(binary, nginx):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (base / "logs").mkdir()
        address = port()
        origins = []
        certificates = []
        for tag in ("app", "fallback"):
            crt, key = base/(tag+".pem"), base/(tag+".key")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-days", "1", "-subj", "/CN="+tag+".test", "-addext",
                            f"subjectAltName=DNS:{tag}.test,DNS:unknown.test,IP:127.0.0.1",
                            "-keyout", key, "-out", crt], check=True, capture_output=True)
            server = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin))
            server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.tls.load_cert_chain(crt, key)
            server.tag = tag.encode()
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            origins.append(server.server_address[1])
            certificates.append(crt)
        conf = base/"nginx.conf"
        conf.write_text(f"""events {{}} error_log stderr; stream {{
            map $ssl_preread_server_name $origin {{ app.test app; default fallback; }}
            upstream app {{ server 127.0.0.1:{origins[0]}; }}
            upstream fallback {{ server 127.0.0.1:{origins[1]}; }}
            server {{ listen 127.0.0.1:{address}; ssl_preread on; proxy_pass $origin; }}
        }}""")
        args = [binary, "-p", str(base)+"/", "-c", conf]
        with running(args + (["-g","daemon off;"] if nginx else []), address):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                for name, tag, cert in (("app.test", b"app", certificates[0]),
                                        ("unknown.test", b"fallback", certificates[1]),
                                        ("127.0.0.1", b"fallback", certificates[1])):
                    ctx = ssl.create_default_context(cafile=str(cert))
                    ctx.minimum_version = ctx.maximum_version = version
                    with socket.create_connection(("127.0.0.1", address), timeout=3) as raw:
                        with ctx.wrap_socket(raw,server_hostname=name) as tls:
                            tls.sendall(b"test")
                            assert receive(tls,len(tag)+4) == tag+b"test"
            with socket.create_connection(("127.0.0.1", address), timeout=3) as plain:
                plain.sendall(b"plain")
                assert receive(plain,13) == b"fallbackplain"
        print(f"{binary.name}: verified six end-to-end TLS sessions and plaintext fallback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx","barbican"):
        parser.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    exercise(args.nginx, True)
    exercise(args.barbican, False)
