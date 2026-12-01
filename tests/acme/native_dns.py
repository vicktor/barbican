"""Prove a single order can authorize the apex and wildcard using independent TXT values at one DNS owner."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.request import Request, urlopen
from certbot_webroot import authority, ports
from native_lifecycle import openssl


def exercise(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        http, tls, management = ports(3)
        with authority(base, args.pebble, args.challtestsrv, http, tls, dns_management=management) as (directory, trust):
            owner = "_acme-challenge.wild.example.test."
            values = {}
            def dns(action, **fields):
                request = Request(f"http://127.0.0.1:{management}/{action}",
                                  data=json.dumps({"host": owner, **fields}).encode())
                with urlopen(request, timeout=5) as response:
                    assert response.status == 200
            try:
                with subprocess.Popen([args.client, base/"state", directory, trust], text=True,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client:
                    leaf = base / "chain.pem"
                    for line in client.stdout:
                        event = json.loads(line)
                        if "chain" in event:
                            leaf.write_text(event["chain"])
                            continue
                        assert event["owner"] == owner and len(event["value"]) == 43
                        assert event["value"] not in values.values()
                        values[event["name"]] = event["value"]
                        dns("set-txt", value=event["value"])
                        client.stdin.write("ready\n")
                        client.stdin.flush()
                    assert client.wait(timeout=10) == 0
                    names = {"*.wild.example.test", "wild.example.test"}
                    assert names == values.keys()
                    sans = openssl("x509", "-in", leaf, "-noout", "-ext", "subjectAltName").decode().splitlines()[1].strip()
                    assert set(sans.split(", ")) == {"DNS:" + n for n in names}
            finally:
                dns("clear-txt")
            print("Pebble authorized both the base domain and wildcard with distinct TXT values and issued both SANs.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("client", "pebble", "challtestsrv"):
        parser.add_argument("--" + option, required=True, type=Path)
    exercise(parser.parse_args())
