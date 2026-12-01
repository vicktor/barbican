"""Check ACME Renewal Information windows, expiry fallback and replacement orders on local Pebble."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen

from certbot_webroot import authority, ports
from native_lifecycle import openssl


def exercise(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        port, tls = ports(2)
        with authority(base, args.pebble, args.challtestsrv, port, tls) as (directory, trust):
            server = json.loads((base / "pebble.json").read_text())["pebble"]["managementListenAddress"]
            context = ssl.create_default_context(cafile=str(trust))
            domain = "renewal.example.test"
            old, new = base / "old", base / "new"
            old.mkdir()
            new.mkdir()

            def run(out, *args_):
                return subprocess.run([args.client, base / "state", directory, trust, str(port), out, *args_],
                                      capture_output=True, timeout=30, check=True).stdout

            run(old, "p256", domain)
            chain = old / "chain.pem"
            end_date = openssl("x509", "-in", chain, "-enddate", "-noout").decode().split("=")[1].strip()
            expiry = ssl.cert_time_to_seconds(end_date)
            now = int(time.time())

            def schedule(at=now):
                return json.loads(run(old, "plan", str(at)))

            def window(start, end):
                def stamp(t):
                    return datetime.fromtimestamp(t, timezone.utc).isoformat()
                policy = {"suggestedWindow": {"start": stamp(start), "end": stamp(end)}}
                payload = {"Certificate": chain.read_text(), "ARIResponse": json.dumps(policy)}
                request = Request(f"https://{server}/set-renewal-info/",
                                  data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
                with urlopen(request, context=context, timeout=5) as response:
                    assert response.status == 200

            assert schedule()["source"] == "ari"
            window(now + 600, now + 800)
            selected = schedule()
            assert now + 600 <= selected["renew_at"] < now + 800 and selected["source"] == "ari"
            assert 21598 <= selected["recheck_after"] <= 21600
            window(now - 100, now - 50)
            assert schedule()["renew_at"] == now
            window(now + 10, now + 5)
            assert schedule() == {"source": "expiry", "renew_at": expiry - 30 * 86400, "recheck_after": 21600}
            assert schedule(expiry) == {"source": "expiry", "renew_at": expiry, "recheck_after": None}
            run(new, "replace", chain, domain)
            assert chain.read_bytes() != (new / "chain.pem").read_bytes()
            assert openssl("x509", "-in", chain, "-pubkey", "-noout") != openssl("x509", "-in", new / "chain.pem", "-pubkey", "-noout")
            assert "is a replacement of" in (base / "ca.log").read_text()
            print("Pebble verified ARI windows, immediate renewal, fallback, expiry and a linked replacement order.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("client", "pebble", "challtestsrv"):
        parser.add_argument("--" + option, required=True, type=Path)
    exercise(parser.parse_args())
