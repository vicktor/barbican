"""Compare binary replacement, rollback and old-generation draining."""
import argparse
import errno
from contextlib import closing
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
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


def bind_port(sock, low):
    if low:
        for port in range(800, 1024):
            try:
                sock.bind(("127.0.0.1", port))
                return
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
        raise RuntimeError("no available low port")
    sock.bind(("127.0.0.1", 0))


def verify_direct_start(pid):
    status = Path(f"/proc/{pid}/status").read_text().splitlines()
    assert any(line.split() == ["NoNewPrivs:", "1"] for line in status)
    assert Path(f"/proc/{pid}/environ").stat().st_uid == 0


def exercise(binary, name, root_start=False):
    with tempfile.TemporaryDirectory(prefix="barbican-upgrade-") as tmp:
        prefix = Path(tmp)
        (prefix / "logs").mkdir()
        account = None
        if root_start:
            import pwd
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
            from service.credentials import http, verify_account
            assert os.geteuid() == 0
            account = pwd.getpwnam("www-data")
            prefix.chmod(0o755)
            os.chown(prefix / "logs", account.pw_uid, account.pw_gid)
        for root in ("first", "second"):
            (prefix / root).mkdir()
            (prefix / root / "index.html").write_bytes(root.encode())
            if root_start:
                secret = prefix / root / "root-only"
                secret.write_bytes(b"private credential test fixture")
                secret.chmod(0o600)
        (prefix / "first/download").write_bytes(BODY)
        executable = prefix / "daemon"
        shutil.copy2(binary, executable)
        main = prefix / "logs/nginx.pid"
        previous = prefix / "logs/nginx.pid.oldbin"
        log = prefix / "logs/error.log"
        config = prefix / "site.conf"
        with socket.socket() as reserve, socket.socket() as other:
            bind_port(reserve, root_start)
            bind_port(other, root_start)
            port = reserve.getsockname()[1]
            second_port = other.getsockname()[1]

        def configure(root):
            user = "user www-data; " if root_start else ""
            config.write_text(f"{user}error_log logs/error.log notice; events {{}} http {{ server {{"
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

            if root_start:
                verify_account(old, name, account)
                assert http(port, "/root-only")[0] == 403
            elif name == "barbican" and sys.platform == "linux":
                verify_direct_start(old)

            def restored():
                return recorded(main) == old and not previous.exists()

            def upgrade():
                os.kill(old, signal.SIGUSR2)
                until(lambda: recorded(previous) == old and recorded(main) not in (None, old),
                      "new generation did not publish its PID")
                until(lambda: fetch(port) == b"second", "new generation did not serve")
                until(lambda: fetch(second_port) == b"second", "second port did not transfer")
                child = recorded(main)
                if root_start:
                    verify_account(child, name, account)
                elif name == "barbican" and sys.platform == "linux":
                    verify_direct_start(child)
                return child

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
                executable.chmod(0o755)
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

            if root_start and name == "barbican":
                configure("second")
                config.write_text(config.read_text().replace("user www-data;", "user nobody nogroup;"))
                os.kill(old, signal.SIGUSR2)
                until(lambda: diagnostic("configured service account"), "missing account mismatch")
                until(restored, "changed account did not restore original PID")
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
            if root_start:
                for endpoint in (port, second_port):
                    assert http(endpoint, "/root-only")[0] == 403
                if name == "barbican":
                    config.write_text(config.read_text().replace("user www-data;", "user nobody nogroup;"))
                    os.kill(child, signal.SIGHUP)
                    until(lambda: diagnostic("changing the service account"), "successor lost reload policy")
                    verify_account(child, name, account)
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
    parser.add_argument("--root-start", action="store_true", help="check service credentials on two low Linux ports")
    args = parser.parse_args()
    for executable, name in [(args.nginx, "nginx"), (args.barbican, "barbican")]:
        exercise(executable, name, args.root_start)
