"""Compare binary replacement, rollback and old-generation draining."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import time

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


def exercise(binary, name):
    with tempfile.TemporaryDirectory(prefix="barbican-upgrade-") as tmp:
        prefix = Path(tmp)
        (prefix / "logs").mkdir()
        for root in ("first", "second"):
            (prefix / root).mkdir()
            (prefix / root / "index.html").write_bytes(root.encode())
        (prefix / "first/download").write_bytes(BODY)
        executable = prefix / "daemon"
        shutil.copy2(binary, executable)
        main = prefix / "logs/nginx.pid"
        previous = prefix / "logs/nginx.pid.oldbin"
        log = prefix / "logs/error.log"
        config = prefix / "site.conf"
        with socket.socket() as reserve, socket.socket() as other:
            reserve.bind(("127.0.0.1", 0))
            other.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
            second_port = other.getsockname()[1]

        def configure(root):
            config.write_text(f"error_log logs/error.log notice; events {{}} http {{ server {{"
                              f" listen 127.0.0.1:{port} sndbuf=32k; listen 127.0.0.1:{second_port}; root {root}; }} }}")

        configure("first")
        # nginx must detach for its original parent to permit a binary change.
        args = [executable, "-p", str(prefix) + "/", "-c", config]
        process = None
        console = prefix / "console.log"
        with console.open("wb") as stream:
            if name == "nginx":
                subprocess.run(args, check=True, timeout=5, stderr=stream)
            else:
                process = subprocess.Popen(args, stderr=stream)

        def diagnostic(marker):
            return marker in log.read_text() or marker in console.read_text()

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
                until(lambda: fetch(second_port) == b"second", "second port did not transfer")
                return recorded(main)

            executable.rename(prefix / "original")
            os.kill(old, signal.SIGUSR2)
            until(lambda: diagnostic("execve() failed" if name == "nginx" else "binary upgrade failed"),
                  "missing exec failure")
            until(restored, "failed exec did not restore original PID")
            assert fetch(port) == b"first"

            shutil.copy2(binary, executable)
            config.write_text("invalid_upgrade_directive;")
            os.kill(old, signal.SIGUSR2)
            until(lambda: diagnostic("invalid_upgrade_directive"), "missing config error")
            until(restored, "invalid config did not restore original PID")
            assert fetch(port) == b"first"

            if name == "barbican":
                # A replacement that execs successfully but never acknowledges startup.
                # Preserve the executable used by the live process, then install a stand-in.
                executable.rename(prefix / "replacement")
                executable.write_text("#!/bin/sh\nexec /bin/sleep 30\n")
                executable.chmod(0o700)
                offset = log.stat().st_size
                start = time.monotonic()
                os.kill(old, signal.SIGUSR2)
                until(lambda: recorded(previous) == old, "stalled successor did not start")
                assert fetch(port) == fetch(second_port) == b"first"
                until(lambda: b"binary handoff failed" in log.read_bytes()[offset:], "missing readiness timeout")
                assert time.monotonic() - start >= 4
                until(restored, "timeout did not restore original PID")
                (prefix / "replacement").replace(executable)
                configure("second")
                config.write_text(config.read_text().replace("sndbuf=32k", "sndbuf=32k backlog=17"))
                os.kill(old, signal.SIGUSR2)
                until(lambda: diagnostic("listen backlogs"), "missing changed backlog diagnostic")
                until(restored, "failed backlog check did not restore original PID")
                assert fetch(port) == fetch(second_port) == b"first"

            configure("second")
            child = upgrade()
            os.kill(child, signal.SIGQUIT)
            until(restored, "original did not recover its PID after successor quit")
            assert fetch(port) == b"first"

            if name == "barbican":
                child = upgrade()
                os.kill(child, signal.SIGKILL)
                until(restored, "unclean successor exit left a stale primary PID")
                assert fetch(port) == fetch(second_port) == b"first"
                bad = prefix / "bad.conf"
                bad.write_text(config.read_text().replace("error_log logs/error.log", "error_log logs/nginx.pid.oldbin"))
                checked = subprocess.run([executable, "-p", prefix, "-c", bad, "-t"], capture_output=True, timeout=3)
                assert checked.returncode != 0 and b"different files" in checked.stderr

            sock, response = download(port)
            with sock, closing(response):
                child = upgrade()
                os.kill(old, signal.SIGQUIT)
                assert response.read() == BODY[1:]
            until(lambda: not previous.exists(), "drained generation retained its PID file")
            assert recorded(main) == child and fetch(port) == fetch(second_port) == b"second"
        finally:
            for path in (previous, main):
                if pid := recorded(path):
                    try:
                        os.kill(pid, signal.SIGQUIT)
                    except ProcessLookupError:
                        pass
            until(lambda: not previous.exists() and not main.exists(), f"{name} cleanup timed out")
            if process is not None:
                assert process.wait(timeout=5) == 0

    print(f"{name} SIGUSR2: PID recovered after failed exec, invalid config and successor quit; "
          f"old generation finished {len(BODY)} bytes during successful takeover.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", type=Path, default=Path("target/debug/barbican"))
    args = parser.parse_args()
    for executable, name in [(args.nginx, "nginx"), (args.barbican, "barbican")]:
        exercise(executable, name)
