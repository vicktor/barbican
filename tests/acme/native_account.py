"""Verify account isolation, restart and interrupted registration against real local CAs."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tempfile

from certbot_webroot import authority, ports


def exercise(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        state = base / "state"
        accounts = []
        for label in ("one", "two"):
            ca = base / label
            ca.mkdir()
            with authority(ca, args.pebble, args.challtestsrv, *ports(2)) as (directory, trust):
                def client():
                    return subprocess.run([args.client, state, directory, trust], capture_output=True, timeout=15)
                created = client()
                assert created.returncode == 0, created.stderr
                account_id = created.stdout.decode().strip()
                accounts.append(account_id)
                record = state / "acme" / hashlib.sha256(directory.encode()).hexdigest() / "default"
                key = record / "key.pk8"
                metadata = record / "account.json"
                expected = {"version": 1, "directory": directory, "account": account_id}
                assert json.loads(metadata.read_bytes()) == expected
                for path in (state / "acme", record.parent, record, key, metadata):
                    assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)
                secret_digest = hashlib.sha256(key.read_bytes()).digest()
                verified = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", key, "-check", "-noout"],
                                          capture_output=True, timeout=5)
                assert verified.returncode == 0
                restored = client()
                assert restored.returncode == 0 and restored.stdout == created.stdout, restored.stderr
                metadata.unlink()  # Registration succeeded at the CA, but its result was not yet durable.
                recovered = client()
                assert recovered.returncode == 0 and recovered.stdout == created.stdout, recovered.stderr
                assert json.loads(metadata.read_bytes()) == expected
                assert hashlib.sha256(key.read_bytes()).digest() == secret_digest
                metadata.write_text(json.dumps({**expected, "version": 2}))
                result = client()
                assert result.returncode != 0 and not result.stdout
                metadata.write_text(json.dumps(expected))
                key.chmod(0o644)
                assert client().returncode != 0
        assert len(set(accounts)) == 2
        print("Two local Pebble CAs accepted signed orders after restart and recovery with the original account keys.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("client", "pebble", "challtestsrv"):
        parser.add_argument("--" + option, required=True, type=Path)
    exercise(parser.parse_args())
