"""Run native ACME on a hosted runner and hand public HTTP-01 values to the operator."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"


def publish(directory, index, host, event):
    token = event["publish"]
    value = event["value"]
    if (event["name"] != host or not re.fullmatch(r"[a-zA-Z0-9_-]{22,256}", token)
            or not re.fullmatch(re.escape(token) + r"\.[a-zA-Z0-9_-]{43}", value)):
        raise ValueError("invalid challenge from native client")
    temporary = directory / "challenge.tmp"
    temporary.write_text(json.dumps(event))
    temporary.replace(directory / f"challenge-{index}.json")
    deadline = time.monotonic() + 480
    while time.monotonic() < deadline:
        got = subprocess.run(["curl", "--noproxy", "*", "--proto", "=http", "--max-time", "5",
                              "--max-filesize", "1024", "-fs", f"http://{host}/.well-known/acme-challenge/{token}"],
                             capture_output=True)
        if got.returncode == 0 and got.stdout == value.encode():
            return
        time.sleep(2)
    raise TimeoutError("public challenge was not observed")


def lifecycle(driver, host, directory):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not re.fullmatch(rf"{label}(?:\.{label})+", host) or len(host) > 253:
        raise ValueError("expected an ASCII DNS hostname")
    with tempfile.TemporaryDirectory() as state, subprocess.Popen(
            [driver, state, STAGING, "public", host], text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client:
        try:
            index, serials = 0, []
            for line in client.stdout:
                event = json.loads(line)
                if "publish" in event:
                    index += 1
                    if index > 2:
                        raise ValueError("unexpected additional authorization")
                    publish(directory, index, host, event)
                    client.stdin.write("ready\n")
                    client.stdin.flush()
                elif "revoked" in event:
                    for cert in event["revoked"]:
                        result = subprocess.run(["openssl", "x509", "-noout", "-issuer", "-serial", "-ext",
                                                 "subjectAltName"], input=cert, text=True, capture_output=True, check=True)
                        lines = result.stdout.splitlines()
                        if "(STAGING)" not in lines[0] or f"DNS:{host}" != lines[-1].strip():
                            raise ValueError("unexpected issuer or SAN")
                        serials.append(next(line for line in lines if line.startswith("serial=")))
            if client.wait() or not index or len(serials) != 2 or serials[0] == serials[1]:
                raise RuntimeError("staging lifecycle failed")
            print("Issued, replaced and revoked both staging leaves:", *serials, flush=True)
        finally:
            if client.poll() is None:
                client.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver", type=Path)
    parser.add_argument("host")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        lifecycle(args.driver, args.host, args.directory)
    except BaseException:
        (args.directory / "failed").touch()
        raise
    (args.directory / "passed").touch()
