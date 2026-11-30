#!/usr/bin/env python3
"""Check the service notification protocol against a real foreground process."""
import argparse
from http.client import HTTPConnection
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile


def compare(binary):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bcn-notify-") as tmp:
        base = Path(tmp)
        (base / "logs").mkdir()
        (base / "index.html").write_bytes(b"ready")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify, socket.socket() as listener:
            address = str(base / "notify")
            notify.bind(address)
            notify.settimeout(4)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            config = base / "site.conf"
            good = f"events {{}} http {{ server {{ listen 127.0.0.1:{port}; root .; }} }}"
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                other = reserve.getsockname()[1]
            extra = f"listen 127.0.0.1:{other};"
            both = good.replace("root .;", extra + " root .;")
            only_extra = good.replace(str(port), str(other))
            config.write_text(both)
            args = [binary, "-p", str(base), "-c", "site.conf"]
            env = dict(os.environ, NOTIFY_SOCKET=address, BARBICAN_LISTEN_STDIN="1")
            with subprocess.Popen(args, stdin=listener, env=env) as daemon:
                try:
                    assert b"READY=1" in notify.recv(4096)
                    assert int((base / "logs/nginx.pid").read_text()) == daemon.pid
                    conn = HTTPConnection("127.0.0.1", other, timeout=2)
                    conn.request("GET", "/")
                    response = conn.getresponse()
                    assert response.status == 200 and response.read() == b"ready"
                    conn.close()
                    for text, expected in [(only_extra, b"Reload failed"), (good, b"Serving reloaded"), ("invalid;", b"Reload failed")]:
                        config.write_text(text)
                        daemon.send_signal(signal.SIGHUP)
                        begin = dict(row.split(b"=", 1) for row in notify.recv(4096).splitlines())
                        assert begin[b"RELOADING"] == b"1" and int(begin[b"MONOTONIC_USEC"]) > 0
                        end = notify.recv(4096)
                        assert b"READY=1" in end and expected in end
                    daemon.send_signal(signal.SIGQUIT)
                    assert b"STOPPING=1" in notify.recv(4096)
                    assert daemon.wait(timeout=3) == 0
                finally:
                    if daemon.poll() is None:
                        daemon.kill()
            config.write_text(good.replace(str(port), str(18081 if port != 18081 else 18082)))
            failed = subprocess.run(args, stdin=listener, env=env, capture_output=True, timeout=3)
            assert failed.returncode != 0 and b"activated listener differs" in failed.stderr
            notify.setblocking(False)
            try:
                notice = notify.recv(4096)
            except BlockingIOError:
                pass
            else:
                raise AssertionError(f"unexpected readiness on startup failure: {notice!r}")
            print("Passed readiness, successful and failed reload, graceful shutdown, and activation mismatch.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", required=True)
    compare(parser.parse_args().barbican)
