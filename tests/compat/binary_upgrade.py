"""Measure nginx SIGUSR2 exec failure, rollback and old-generation draining."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile

from reload import fetch, until
from shutdown import BODY, download


def recorded(path):
    try:
        text = path.read_text().strip()
    except FileNotFoundError:
        return None
    if not text:
        return None
    pid = int(text)
    assert pid > 1, (path, pid)
    return pid


def reference(nginx):
    with tempfile.TemporaryDirectory(prefix="barbican-upgrade-") as tmp:
        prefix = Path(tmp)
        (prefix / "logs").mkdir()
        for root in ("first", "second"):
            (prefix / root).mkdir()
            (prefix / root / "index.html").write_bytes(root.encode())
        (prefix / "first/download").write_bytes(BODY)
        executable = prefix / "daemon"
        shutil.copy2(nginx, executable)
        main = prefix / "logs/nginx.pid"
        previous = prefix / "logs/nginx.pid.oldbin"
        log = prefix / "logs/error.log"
        config = prefix / "site.conf"
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]

        def configure(root):
            config.write_text(f"error_log logs/error.log notice; events {{}} http {{ server {{"
                              f" listen 127.0.0.1:{port} sndbuf=32k; root {root}; }} }}")

        configure("first")
        # nginx must detach for its original parent to permit a binary change.
        subprocess.run([executable, "-p", str(prefix) + "/", "-c", config], check=True, timeout=5)
        try:
            until(lambda: recorded(main), "initial PID unavailable")
            old = recorded(main)
            until(lambda: fetch(port) == b"first", "original generation did not serve")

            def restored():
                return recorded(main) == old and not previous.exists()

            def upgrade():
                os.kill(old, signal.SIGUSR2)
                until(lambda: recorded(previous) == old and recorded(main) not in (None, old),
                      "new generation did not publish its PID")
                until(lambda: fetch(port) == b"second", "new generation did not serve")
                return recorded(main)

            executable.rename(prefix / "original")
            os.kill(old, signal.SIGUSR2)
            until(lambda: "execve() failed" in log.read_text(), "missing exec failure")
            until(restored, "failed exec did not restore original PID")
            assert fetch(port) == b"first"

            shutil.copy2(nginx, executable)
            config.write_text("invalid_upgrade_directive;")
            os.kill(old, signal.SIGUSR2)
            until(lambda: "invalid_upgrade_directive" in log.read_text(), "missing config error")
            until(restored, "invalid config did not restore original PID")
            assert fetch(port) == b"first"

            configure("second")
            child = upgrade()
            os.kill(child, signal.SIGQUIT)
            until(restored, "original did not recover its PID after successor quit")
            assert fetch(port) == b"first"

            sock, response = download(port)
            with sock, closing(response):
                child = upgrade()
                os.kill(old, signal.SIGQUIT)
                assert response.read() == BODY[1:]
            until(lambda: not previous.exists(), "drained generation retained its PID file")
            assert recorded(main) == child and fetch(port) == b"second"
        finally:
            for path in (previous, main):
                if pid := recorded(path):
                    try:
                        os.kill(pid, signal.SIGQUIT)
                    except ProcessLookupError:
                        pass
            until(lambda: not previous.exists() and not main.exists(), "nginx cleanup timed out")

    print(f"nginx SIGUSR2: PID recovered after failed exec, invalid config and successor quit; "
          f"old generation finished {len(BODY)} bytes during successful takeover.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    reference(parser.parse_args().nginx)
