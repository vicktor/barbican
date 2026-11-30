#!/usr/bin/env python3
"""Compare Linux service credentials and file permissions under a root-started daemon."""
import argparse
from http.client import HTTPConnection
import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import tempfile
import time


def fields(pid):
    return dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)


def http(port, path):
    conn = HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def compare(nginx, barbican):
    assert os.geteuid() == 0
    with tempfile.TemporaryDirectory(prefix="barbican-credentials-") as tmp:
        base = Path(tmp)
        base.chmod(0o755)
        account = pwd.getpwnam("www-data")
        logs = base / "logs"
        logs.mkdir()
        os.chown(logs, account.pw_uid, account.pw_gid)
        (base / "html").mkdir()
        (base / "html/index.html").write_bytes(b"public")
        secret = base / "html/root-only"
        secret.write_bytes(b"private credential test fixture")
        secret.chmod(0o600)
        ports = []
        for port in range(800, 1024):
            with socket.socket() as reserve:
                try:
                    reserve.bind(("127.0.0.1", port))
                except OSError:
                    continue
                ports.append(port)
            if len(ports) == 2:
                break
        if len(ports) != 2:
            raise RuntimeError("two unused low loopback ports required")
        port, second = ports
        site = f"events {{}} http {{ server {{ listen 127.0.0.1:{port}; listen 127.0.0.1:{second}; root html; }} }}"
        path = base / "site.conf"
        for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
            for declaration in ("user www-data;", "user www-data www-data;"):
                path.write_text(declaration + site)
                args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
                start = args + (["-g", "daemon off;"] if name == "nginx" else [])
                with subprocess.Popen(start) as daemon:
                    try:
                        deadline = time.monotonic() + 6
                        while True:
                            assert daemon.poll() is None, name
                            try:
                                if http(port, "/") == (200, b"public"):
                                    break
                            except (TimeoutError, ConnectionError):
                                pass
                            if time.monotonic() >= deadline:
                                raise AssertionError(f"{name} did not serve")
                            time.sleep(.02)
                        worker = daemon.pid
                        if name == "nginx":
                            for entry in Path("/proc").glob("[0-9]*/status"):
                                try:
                                    child = fields(entry.parent.name)
                                except (FileNotFoundError, ProcessLookupError, PermissionError):
                                    continue
                                if int(child["PPid"]) == daemon.pid:
                                    worker = int(child["Pid"])
                                    break
                            assert worker != daemon.pid
                        state = fields(worker)
                        assert set(map(int, state["Uid"].split())) == {account.pw_uid}
                        assert set(map(int, state["Gid"].split())) == {account.pw_gid}
                        assert http(second, "/") == (200, b"public")
                        assert http(second, "/root-only")[0] == http(port, "/root-only")[0] == 403
                        if name == "barbican":
                            assert int(state["NoNewPrivs"]) == 1
                            for field in ("CapEff", "CapPrm", "CapInh", "CapAmb"):
                                assert int(state[field], 16) == 0
                        subprocess.run(args + ["-s", "quit"], check=True, capture_output=True, timeout=3)
                        assert daemon.wait(timeout=4) == 0
                    finally:
                        if daemon.poll() is None:
                            daemon.send_signal(signal.SIGTERM)
                            daemon.wait(timeout=4)
                for file in logs.iterdir():
                    file.unlink()
        for declaration in ("", "user root;", "user www-data root;", "user nonexisting_barbican_fixture;", "user www-data nonexisting_barbican_fixture;"):
            path.write_text(declaration + site)
            result = subprocess.run([barbican, "-p", str(base), "-c", "site.conf"], capture_output=True, timeout=3)
            assert result.returncode != 0 and not (logs / "nginx.pid").exists()
        print("Matched nginx worker UID/GID and protected-file denial; Barbican dropped saved IDs and capabilities.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True)
    parser.add_argument("--barbican", required=True)
    args = parser.parse_args()
    compare(args.nginx, args.barbican)
