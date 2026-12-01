"""Prove native issuance, renewal and revocation while Barbican already owns the HTTP listener."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile

from certbot_webroot import authority, ports, process
from native_lifecycle import openssl


def exercise(args):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        base = Path(tmp)
        port, tls = ports(2)
        challenges = base / "html/.well-known/acme-challenge"
        challenges.mkdir(parents=True)
        (base / "logs").mkdir()
        (base / "site.conf").write_text(f"events {{}} http {{ server {{ listen 127.0.0.1:{port}; root html; }} }}")
        stack.enter_context(process([args.barbican, "-p", base, "-c", "site.conf"], port, base / "daemon.log"))
        directory, trust = stack.enter_context(authority(base, args.pebble, args.challtestsrv, port, tls))
        name = "existing-http.example.test"
        with subprocess.Popen([args.client, base / "state", directory, trust, name], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as client:
            active = set()
            published = set()
            completed = False
            for line in client.stdout:
                data = json.loads(line)
                if "publish" in data:
                    token = data["publish"]
                    assert data["name"] == name and token not in published
                    with (challenges / token).open("x") as f:
                        f.write(data["value"])
                    published.add(token)
                    active.add(token)
                    client.stdin.write("ready\n")
                    client.stdin.flush()
                elif "remove" in data:
                    token = data["remove"]
                    active.remove(token)
                    (challenges / token).unlink()
                else:
                    chains = data["revoked"]
                    assert len(chains) == 2 and chains[0] != chains[1]
                    for i, pem in enumerate(chains):
                        path = base / f"leaf-{i}.pem"
                        path.write_text(pem)
                        assert name.encode() in openssl("x509", "-in", path, "-noout", "-ext", "subjectAltName")
                    completed = True
            assert client.wait(timeout=10) == 0 and completed and len(published) == 2 and not active
        assert not list(challenges.iterdir())
        print("Native client issued, renewed and revoked with Barbican serving both tokens on the existing listener.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("barbican", "client", "pebble", "challtestsrv"):
        parser.add_argument("--" + option, required=True, type=Path)
    exercise(parser.parse_args())
