"""Check authenticated status, reload completion, framing and binary takeover on the real daemon."""
import argparse
import json
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time
from urllib.request import urlopen


def until(probe):
    end = time.monotonic() + 8
    while time.monotonic() < end:
        try:
            if value := probe():
                return value
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        time.sleep(.025)
    raise TimeoutError("control endpoint did not reach expected state")


def exercise(binary):
    # Both Darwin and Linux impose a short pathname limit on Unix sockets.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-") as tmp:
        base = Path(tmp)
        ctl = base / "control.sock"
        config = base / "site.conf"
        (base / "logs").mkdir()
        (base / "a").write_text("first")
        (base / "b").write_text("second")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        def configure(index):
            config.write_text(f"events {{}} http {{ server {{ listen 127.0.0.1:{port}; root .; index {index}; }} }}")
        def command(operation, success=True):
            result = subprocess.run([binary, "control", operation, "--socket", ctl, "--json"],
                                    capture_output=True, timeout=8)
            assert (result.returncode == 0) == success, result.stderr
            return json.loads(result.stdout)
        def body():
            with urlopen(f"http://127.0.0.1:{port}/", timeout=3) as response:
                return response.read()
        def malformed(data):
            with socket.socket(socket.AF_UNIX) as c:
                c.settimeout(4)
                c.connect(str(ctl))
                c.sendall(data)
                c.shutdown(socket.SHUT_WR)
                try:
                    assert not c.recv(1)
                except ConnectionResetError:
                    pass
        configure("a")
        env = dict(os.environ, BARBICAN_CONTROL_SOCKET=str(ctl))
        with (base / "log").open("w+b") as log, subprocess.Popen([binary, "-p", base, "-c", config], env=env,
                                                      stdout=log, stderr=log) as daemon:
            child = None
            try:
                until(ctl.exists)
                initial = command("status")
                assert initial["pid"] == daemon.pid and initial["generation"] == 1
                assert stat.S_IMODE(ctl.stat().st_mode) == 0o600 and body() == b"first"
                configure("b")
                assert command("reload")["generation"] == 2 and body() == b"second"
                config.write_text("invalid_reload;")
                failed = command("reload", success=False)
                assert failed["outcome"] == "reload_failed" and failed["generation"] == 2 and body() == b"second"
                malformed(struct.pack(">I", 8193))
                malformed(struct.pack(">I", 100) + b"{}")
                for bad in ({"version":2,"id":5,"operation":"status"},
                            {"version":1,"id":5,"operation":"invalid"}):
                    data = json.dumps(bad).encode()
                    malformed(struct.pack(">I", len(data)) + data)
                assert command("status")["generation"] == 2
                configure("a")
                os.kill(daemon.pid, signal.SIGHUP)
                until(lambda: command("status")["generation"] == 3)
                assert body() == b"first"
                os.kill(daemon.pid, signal.SIGUSR2)
                until(lambda: ctl.exists() and ctl.readlink().name != ".bc-" + initial["instance"])
                newer = command("status")
                child = newer["pid"]
                assert child != daemon.pid and newer["generation"] == 1 and newer["instance"] != initial["instance"]
                os.kill(child, signal.SIGKILL)
                until(lambda: ctl.exists() and ctl.readlink().name == ".bc-" + initial["instance"])
                child = None
                assert command("status")["pid"] == daemon.pid and body() == b"first"
            finally:
                if child and child != daemon.pid:
                    try:
                        os.kill(child, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                daemon.terminate()
                daemon.wait(timeout=6)
        assert not ctl.is_symlink() and not list(base.glob(".bc-*"))
        print("Control replies tracked generations, retained failed reloads and followed binary takeover and rollback.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", required=True, type=Path)
    exercise(parser.parse_args().barbican)
