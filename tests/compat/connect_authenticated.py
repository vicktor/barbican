"""Verify the explicit authenticated HTTP/1.1 CONNECT extension against owned TLS/echo fixtures."""
import argparse
from base64 import b64encode
from contextlib import ExitStack
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading

from http_basic_auth import entry
from php_fpm import port
from tls_http import keypair, running


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.arrivals.append(1)
        while data := self.request.recv(8192):
            self.request.sendall(data)


def run(binary):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (base/"logs").mkdir()
        cert, key = keypair(base, "front")
        password = secrets.token_hex(16).encode()
        (base/"users").write_bytes(entry(password))
        echo = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0),Echo))
        echo.arrivals = []
        thread = threading.Thread(target=echo.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(echo.shutdown)
        listener = port()
        allowed = f"127.0.0.1:{echo.server_address[1]}"
        other = f"127.0.0.1:{port()}"
        conf = base/"front.conf"
        config = f"""events {{}} error_log stderr; http {{ server {{
            listen 127.0.0.1:{listener} ssl; root .; ssl_certificate {cert}; ssl_certificate_key {key};
            auth_basic proxy; auth_basic_user_file {base}/users;
            barbican_connect_allow {allowed};
        }} }}"""
        args = [binary, "-p", str(base)+"/", "-c", conf]
        for invalid in [config.replace("auth_basic proxy;", "auth_basic off;"),
                        config.replace(allowed, "0.0.0.0:0"),
                        config.replace(" ssl;", ";")]:
            conf.write_text(invalid)
            assert subprocess.run([*args, "-t"],capture_output=True).returncode != 0
        conf.write_text(config)
        ctx = ssl.create_default_context(cafile=str(cert))
        good = b"Basic " + b64encode(b"reader:"+password)
        bad = b"Basic " + b64encode(b"reader:incorrect")
        with running(args,listener):
            for target, credentials, field, expected in [
                (allowed,None,None,407),(allowed,bad,"Proxy-Authorization",407),
                (allowed,good,"Authorization",407),(other,good,"Proxy-Authorization",403),
                (allowed,good,"Proxy-Authorization",200)]:
                with socket.create_connection(("127.0.0.1",listener),timeout=3) as raw:
                    with ctx.wrap_socket(raw,server_hostname="localhost") as conn:
                        auth = field.encode()+b": "+credentials+b"\r\n" if field else b""
                        conn.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n".encode()+auth+b"\r\n"+
                                     (b"payload" if expected == 200 else b""))
                        reader = conn.makefile("rb")
                        with reader:
                            line = reader.readline()
                            assert int(line.split()[1]) == expected, (expected,line)
                            fields = []
                            while (line := reader.readline()) not in (b"\r\n", b""):
                                fields.append(line.lower())
                            if expected == 407:
                                assert any(f.startswith(b"proxy-authenticate: basic") for f in fields)
                            if expected == 200:
                                assert reader.read(7) == b"payload"
                                conn.sendall(b"more")
                                assert reader.read(4) == b"more"
                            else:
                                assert not echo.arrivals
        assert echo.arrivals == [1]
        print("Verified TLS, proxy credentials, destination restriction, buffered data and bidirectional relay.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican",type=Path,required=True)
    run(parser.parse_args().barbican)
