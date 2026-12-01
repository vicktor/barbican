"""Issue through a shared HTTP listener and verify that challenges stay within their virtual host."""
import argparse
from contextlib import ExitStack, contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

from certbot_webroot import authority, ports, process
from native_lifecycle import openssl


@contextmanager
def publish(path, name, token, value, outcome):
    msg = json.dumps({"version": 1, "id": 42, "operation": {"publish_http":
                      {"name": name, "token": token, "value": value}}}).encode()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(4)
        sock.connect(str(path))
        sock.sendall(struct.pack(">I", len(msg)) + msg)
        with sock.makefile("rb") as reader:
            size, = struct.unpack(">I", reader.read(4))
            assert 0 < size <= 8192
            reply = json.loads(reader.read(size))
            assert reply["id"] == 42 and reply["outcome"] == outcome, reply
        yield


def exercise(args):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-ac-") as tmp, ExitStack() as stack:
        base = Path(tmp)
        port, tls = ports(2)
        ctl = base / "control.sock"
        name = "existing-http.example.test"
        neighbor = "neighbor.example.test"
        root = base / "html"
        root.mkdir()
        (base / "logs").mkdir()
        config = base / "site.conf"
        def configure(domain):
            config.write_text(f"""events {{}} http {{ server {{ listen 127.0.0.1:{port};
                server_name {neighbor}; root html; return 200 neighbor; }}
                server {{ listen 127.0.0.1:{port}; server_name {domain}; root html; return 200 site; }} }}""")
        configure(name)
        stack.enter_context(process([args.barbican, "-p", base, "-c", config], port, base / "daemon.log",
                                    dict(os.environ, BARBICAN_CONTROL_SOCKET=str(ctl))))

        token = "A" * 24
        value = token + "." + "b" * 43
        path = "/.well-known/acme-challenge/" + token
        def get(host, target=path):
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request("GET", target, headers={"Host": host})
                response = conn.getresponse()
                assert response.status == 200
                return response.read()
            finally:
                conn.close()

        def reload():
            subprocess.run([args.barbican, "control", "reload", "--socket", ctl], capture_output=True,
                           check=True, timeout=5)

        assert get(name) == b"site" and get(neighbor) == b"neighbor"
        with publish(ctl, "unconfigured.test", token, value, "rejected"), publish(ctl, name, token, "bad", "rejected"):
            assert get(name) == b"site"
        with publish(ctl, name, token, value, "success"):
            assert get(name.upper() + ":" + str(port)) == value.encode()
            assert get(name, path + "?extra") == b"site"
            assert get(neighbor) == get("unconfigured.test") == b"neighbor"
            with publish(ctl, name, token, value, "rejected"):
                assert get(name) == value.encode()
            reload()
            assert get(name) == value.encode()
            configure("different.example.test")
            reload()
            assert get(name) == b"neighbor"
            configure(name)
            reload()
            assert get(name) == value.encode()
        end = time.monotonic() + 3
        while get(name) != b"site":
            assert time.monotonic() < end, "closed lease still serves a challenge"
            time.sleep(.025)
        # Leave space for administration even when every challenge slot is in use.
        with ExitStack() as leases:
            for n in range(100):
                t = f"{n:024d}"
                leases.enter_context(publish(ctl, name, t, t + "." + "b" * 43, "success"))
            with publish(ctl, name, token, value, "rejected"):
                reload()
                assert get(neighbor) == b"neighbor"
        directory, trust = stack.enter_context(authority(base, args.pebble, args.challtestsrv, port, tls))
        result = subprocess.run([args.client, base / "state", directory, trust, name, ctl],
                                capture_output=True, check=True, timeout=60)
        first, second = json.loads(result.stdout)["revoked"]
        assert first != second
        for index, chain in enumerate((first, second)):
            cert = base / f"issued-{index}.pem"
            cert.write_text(chain)
            assert name.encode() in openssl("x509", "-in", cert, "-noout", "-ext", "subjectAltName")
        assert list(root.iterdir()) == [] and get(neighbor) == b"neighbor"
        print("Pebble issued, renewed and revoked via the daemon socket; host isolation, reload and lease closure passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("barbican", "client", "pebble", "challtestsrv"):
        parser.add_argument("--" + option, required=True, type=Path)
    exercise(parser.parse_args())
