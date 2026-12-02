"""Compare issuer-signed and delegated OCSP staples over TLS against nginx."""
import argparse
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time
from urllib.parse import unquote

from tls_http import running


def openssl(*command):
    result = subprocess.run(["openssl", *command], capture_output=True, timeout=10)
    if result.returncode:
        raise RuntimeError(result.stderr.decode())
    return result.stdout


def fixtures(base, responder, hostname="site.test"):
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    ca, ca_key = base / "ca.pem", base / "ca.key"
    openssl("req", "-x509", *ec, "-days", "2", "-subj", "/CN=OCSP CA", "-keyout", ca_key, "-out", ca,
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,digitalSignature")
    def signed(name, serial, eku):
        cert, key, csr, ext = (base / (name + suffix) for suffix in (".pem", ".key", ".csr", ".ext"))
        openssl("req", "-new", *ec, "-subj", "/CN=" + name, "-keyout", key, "-out", csr)
        ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={eku}\n"
                       f"subjectAltName=DNS:{hostname}\nauthorityInfoAccess=OCSP;URI:http://127.0.0.1:{responder}/status\n")
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", str(serial),
                "-days", "1", "-extfile", ext, "-out", cert)
        return cert, key
    leaf, key = signed("site", 25, "serverAuth")
    signer = signed("responder", 26, "OCSPSigning")
    other, _ = signed("other", 27, "serverAuth")
    index = base / "index"
    def proof(name, cert, signer, revoked=False, validity=("-ndays", "1")):
        serial = openssl("x509", "-in", cert, "-noout", "-serial").decode().strip().split("=")[1]
        entry = "R\t491231235959Z\t240101000000Z" if revoked else "V\t491231235959Z\t"
        index.write_text(f"{entry}\t{serial}\tunknown\t/CN=test\n")
        out = base / (name + ".der")
        openssl("ocsp", "-issuer", ca, "-cert", cert, "-no_nonce", "-rsigner", signer[0], "-rkey", signer[1],
                "-CA", ca, "-index", index, "-respout", out, *validity)
        return out
    file = proof("issuer", leaf, (ca, ca_key))
    delegated = proof("delegated", leaf, signer)
    invalid = [proof("other-serial", other, signer), proof("revoked", leaf, signer, True),
               proof("unauthorized", leaf, (other, base / "other.key"))]
    return ca, leaf, key, file, delegated, invalid, proof("short", leaf, signer, validity=("-nmin", "1"))


class Responder(BaseHTTPRequestHandler):
    def answer(self, request):
        if request != self.server.request_der:
            self.send_error(400)
            return
        body = self.server.response_der
        self.send_response(200)
        self.send_header("Content-Type", "application/ocsp-response")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.answer(base64.b64decode(unquote(self.path.removeprefix("/status/"))))

    def do_POST(self):
        self.answer(self.rfile.read(int(self.headers["Content-Length"])))

    def log_message(self, *args):
        pass


def exercise(args):
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Responder) as server:
        base = Path(tmp)
        (base / "html").mkdir()
        (base / "logs").mkdir()
        ca, leaf, key, file, delegated, invalid, short = fixtures(base, server.server_port)
        request = base / "request.der"
        openssl("ocsp", "-issuer", ca, "-cert", leaf, "-no_nonce", "-reqout", request)
        server.request_der = request.read_bytes()
        server.response_der = delegated.read_bytes()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        conf = base / "site.conf"
        def write(path):
            policy = f"ssl_stapling_file {path};" if path else ""
            vhost = f"listen 127.0.0.1:{port} ssl; root html; ssl_certificate {leaf}; ssl_certificate_key {key}; return 200 ok;"
            conf.write_text(f"""events {{}} http {{ ssl_stapling on; ssl_stapling_verify on; ssl_trusted_certificate {ca};
                server {{ {vhost} server_name site.test; {policy} }}
                server {{ {vhost} server_name off.test; ssl_stapling off; }}
            }}""")
        def handshake(name, version):
            return subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", name,
                                   "-CAfile", ca, "-verify_return_error", "-status", version],
                                  input=b"", capture_output=True, check=True, timeout=4).stdout
        for binary in (args.nginx, args.barbican):
            common = [binary, "-c", conf, "-p", str(base) + "/"]
            for path in (file, delegated, None):
                write(path)
                subprocess.run([*common, "-t"], check=True, capture_output=True)
                with running(common + (["-g", "daemon off;"] if binary == args.nginx else []), port):
                    for version in ("-tls1_2", "-tls1_3"):
                        until = time.monotonic() + 8
                        while True:
                            result = handshake("site.test", version)
                            if b"Cert Status: good" in result and b"Serial Number: 19" in result:
                                break
                            if time.monotonic() > until:
                                raise AssertionError((binary, path, version, result[:600]))
                            time.sleep(.1)
                        absent = handshake("off.test", version)
                        assert b"cert status:" not in absent.lower(), (binary, path, version, absent[:800])
            if binary == args.barbican:
                bad = base / "malformed.der"
                bad.write_bytes(b"bad")
                # Change the signed thisUpdate/producedAt bytes without changing their DER length.
                forged = base / "forged.der"
                contents = file.read_bytes()
                stamp = re.search(rb"\d{14}Z", contents)
                replaced = bytearray(contents)
                replaced[stamp.start() + 3] -= 1
                forged.write_bytes(replaced)
                for path in [bad, forged, *invalid]:
                    write(path)
                    fail = subprocess.run([*common, "-t"], capture_output=True)
                    assert fail.returncode and b"OCSP" in fail.stderr, (path, fail)
                write(short)
                with running(common, port):
                    initial = handshake("site.test", "-tls1_2")
                    assert b"Cert Status: good" in initial
                    until = time.monotonic() + 65
                    while b"Cert Status: good" in handshake("site.test", "-tls1_2"):
                        if time.monotonic() > until:
                            raise AssertionError("expired staple still visible")
                        time.sleep(1)
                assert subprocess.run([*common, "-t"], capture_output=True).returncode
            print(f"{binary.name}: issuer, delegated and HTTP responder staples verified over TLS 1.2 and TLS 1.3.")
        server.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", required=True, type=Path)
    exercise(parser.parse_args())
