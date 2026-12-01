"""Check native standalone HTTP-01 using real challenges, independent TLS verification and CA status."""
import argparse
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
from urllib.request import urlopen

from certbot_webroot import authority, ports


def openssl(*command):
    return subprocess.run(["openssl", *command], capture_output=True, check=True, timeout=10).stdout


def exercise(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        port, tls = ports(2)
        with authority(base, args.pebble, args.challtestsrv, port, tls) as (directory, trust):
            server = json.loads((base / "pebble.json").read_text())["pebble"]["managementListenAddress"]
            context = ssl.create_default_context(cafile=str(trust))

            def get(path):
                with urlopen(f"https://{server}/{path}", context=context, timeout=5) as response:
                    return response.read()

            root = base / "issuer-root.pem"
            root.write_bytes(get("roots/0"))
            names = ["first.example.test", "second.example.test"]
            serials = set()
            for algorithm, bits in (("p256", 256), ("rsa2048", 2048), ("rsa3072", 3072)):
                out = base / algorithm
                out.mkdir()
                command = [args.client, base / "state", directory, trust, str(port), out]
                subprocess.run([*command, algorithm, *names], check=True, timeout=45)
                chain, key = out / "chain.pem", out / "key.pem"
                assert openssl("pkey", "-in", key, "-pubout") == openssl("x509", "-in", chain, "-pubkey", "-noout")
                assert f"({bits} bit".encode() in openssl("x509", "-in", chain, "-text", "-noout")
                sans = openssl("x509", "-in", chain, "-noout", "-ext", "subjectAltName").decode().splitlines()[1].strip()
                assert set(sans.split(", ")) == {"DNS:" + n for n in names}
                for name in names:
                    openssl("verify", "-CAfile", root, "-untrusted", chain, "-verify_hostname", name, chain)
                serial = openssl("x509", "-in", chain, "-noout", "-serial").decode().strip().split("=")[1]
                status = "cert-status-by-serial/" + serial
                assert serial not in serials and json.loads(get(status))["Status"] == "Valid"
                serials.add(serial)
                subprocess.run([*command, "revoke"], check=True, timeout=15)
                record = json.loads(get(status))
                assert (record["Status"], record["Reason"]) == ("Revoked", 4)
            alpn = base / "alpn"
            alpn.mkdir()
            subprocess.run([args.client, base / "state", directory, trust, str(tls), alpn, "alpn", *names],
                           check=True, timeout=45)
            for name in names:
                openssl("verify", "-CAfile", root, "-untrusted", alpn / "chain.pem", "-verify_hostname", name,
                        alpn / "chain.pem")
            refused = subprocess.run([*command, "p256", "*.example.test"], capture_output=True, timeout=10)
            assert refused.returncode != 0 and b"wildcards require DNS-01" in refused.stderr
            failed = base / "failed"
            failed.mkdir()
            wrong_port, = ports(1)
            while wrong_port == port:
                wrong_port, = ports(1)
            result = subprocess.run([args.client, base / "state", directory, trust, str(wrong_port),
                                     failed, "p256", *names], capture_output=True, timeout=45)
            assert result.returncode != 0 and b"challenge validation" in result.stderr and not list(failed.iterdir())
            print("Pebble verified two HTTP-01 names for each of P-256, RSA-2048 and RSA-3072; all three revocations and a two-name TLS-ALPN-01 issuance checked.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("client", "pebble", "challtestsrv"):
        parser.add_argument("--" + option, required=True, type=Path)
    exercise(parser.parse_args())
