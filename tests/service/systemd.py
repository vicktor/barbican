#!/usr/bin/env python3
"""Exercise the packaged units with a real system manager on a disposable Linux host."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))
from binary_upgrade import recorded
from reload import fetch, until
from shutdown import BODY, download

UNITS = Path(__file__).resolve().parents[2] / "packaging/systemd"


def systemctl(*args, check=True):
    return subprocess.run(["systemctl", *args], check=check, text=True,
                          capture_output=True, timeout=45).stdout.strip()


def main(binary):
    name = "barbican-test-" + uuid.uuid4().hex[:8]
    service = name + ".service"
    unitdir = Path("/run/systemd/system")
    # Some runners mount /run with noexec. Only unit and PID files belong there.
    with tempfile.TemporaryDirectory(dir="/opt", prefix=name) as tmp:
        base = Path(tmp)
        base.chmod(0o755)
        shutil.copy2(binary, base / "barbican")
        (base / "index.html").write_bytes(b"first generation")
        (base / "second.html").write_bytes(b"second generation")
        (base / "third.html").write_bytes(b"third generation")
        (base / "download").write_bytes(BODY)
        with socket.socket() as reserve, socket.socket() as another:
            reserve.bind(("127.0.0.1", 0))
            another.bind(("127.0.0.1", 0))
            port, other = (sock.getsockname()[1] for sock in (reserve, another))
        config = (UNITS / "barbican.conf").read_text().replace("/run/barbican/", f"/run/{name}/").replace(
            "/var/log/barbican/", f"/var/log/{name}/").replace("/usr/share/barbican/html", str(base)).replace("18081;", f"{port} sndbuf=32k; listen 127.0.0.1:{other};")
        path = base / "barbican.conf"
        path.write_text(config)
        unit = (UNITS / "barbican.service").read_text().replace("/usr/sbin/barbican", str(base / "barbican")).replace(
            "/etc/barbican", str(base)).replace("=barbican\n", "=" + name + "\n")
        service_file = unitdir / service
        socket_file = unitdir / (name + ".socket")
        dropin = unitdir / (service + ".d")
        service_file.write_text(unit)
        socket_file.write_text((UNITS / "barbican.socket").read_text().replace("18081", str(port)))

        renew_service = name + "-renew.service"
        renew_timer = name + "-renew.timer"
        renew_file = unitdir / renew_service
        timer_file = unitdir / renew_timer
        renew_file.write_text((UNITS / "barbican-renew.service").read_text()
                              .replace("barbican.service", service)
                              .replace("/usr/sbin/barbican", str(base / "barbican"))
                              .replace("%S/barbican/state", f"%S/{name}/state").replace("/etc/barbican", str(base))
                              .replace("=barbican\n", "=" + name + "\n")
                              .replace("/run/barbican", f"/run/{name}")
                              .replace("/var/log/barbican", f"/var/log/{name}"))
        timer_file.write_text((UNITS / "barbican-renew.timer").read_text()
                              .replace("barbican-renew.service", renew_service))

        primary = Path(f"/run/{name}/barbican.pid")
        oldbin = Path(str(primary) + ".oldbin")

        def main_pid():
            return int(systemctl("show", "-p", "MainPID", "--value", service))

        def successor(pid):
            os.kill(pid, signal.SIGUSR2)
            until(lambda: recorded(oldbin) == pid and recorded(primary) not in (None, pid), "successor PID missing")
            until(lambda: fetch(other) == b"third generation", "successor did not serve its new index")
            assert main_pid() == pid
            return recorded(primary)

        try:
            subprocess.run(["systemd-analyze", "verify", str(service_file), str(socket_file),
                            str(renew_file), str(timer_file)], check=True)
            systemctl("daemon-reload")
            for activated in (False, True):
                path.write_text(config)
                if activated:
                    dropin.mkdir()
                    shutil.copy(UNITS / "socket-activation.conf", dropin / "activation.conf")
                    systemctl("daemon-reload")
                    systemctl("start", name + ".socket")
                else:
                    systemctl("start", service)
                if not activated:
                    systemctl("start", renew_timer)
                    assert systemctl("is-active", renew_timer) == "active"
                    assert systemctl("show", "-p", "NextElapseUSecRealtime", "--value", renew_timer) not in ("", "n/a")
                    systemctl("start", renew_service)
                    assert systemctl("show", "-p", "Result", "--value", renew_service) == "success"
                    systemctl("stop", renew_timer)
                assert fetch(port) == b"first generation"
                pid = int(systemctl("show", "-p", "MainPID", "--value", service))
                assert pid == int(Path(f"/run/{name}/barbican.pid").read_text())
                status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
                assert all(int(uid) > 0 for uid in status["Uid"].split())
                assert int(status["CapEff"], 16) == int(status["CapBnd"], 16) == 0
                assert int(status["NoNewPrivs"]) == 1
                assert int(status["Seccomp"]) == 2
                for unit_name in (service, renew_service):
                    for flag in ("ProtectClock", "ProtectKernelLogs", "RestrictRealtime",
                                 "RestrictSUIDSGID", "MemoryDenyWriteExecute"):
                        assert systemctl("show", "-p", flag, "--value", unit_name) == "yes", (unit_name, flag)
                    assert systemctl("show", "-p", "SystemCallArchitectures", "--value", unit_name) == "native"

                path.write_text(config.replace("index.html;", "second.html;"))
                systemctl("reload", service)
                assert fetch(port) == b"second generation"
                path.write_text("invalid_for_reload;")
                systemctl("reload", service, check=False)
                assert "Reload failed" in systemctl("show", "-p", "StatusText", "--value", service)
                assert fetch(port) == b"second generation"
                shutil.copy2(binary, base / "replacement")
                (base / "replacement").replace(base / "barbican")
                if activated:
                    # Removing the manager-owned socket during exec must preserve the old process.
                    path.write_text(config.replace(f"listen 127.0.0.1:{port} sndbuf=32k;", ""))
                    os.kill(pid, signal.SIGUSR2)
                    until(lambda: "successor exited; original PID restored" in subprocess.run(
                        ["journalctl", "--no-pager", f"_PID={pid}", "-u", service],
                        check=True, text=True, capture_output=True).stdout, "missing activation rollback")
                    assert recorded(primary) == main_pid() == pid and not oldbin.exists()
                path.write_text(config.replace("index.html;", "third.html;"))
                child = successor(pid)
                os.kill(child, signal.SIGKILL)
                until(lambda: recorded(primary) == pid and not oldbin.exists(), "successor crash did not roll back")
                assert main_pid() == pid and fetch(port) == b"second generation"
                sock, response = download(port)
                with sock, closing(response):
                    child = successor(pid)
                    os.kill(pid, signal.SIGQUIT)
                    until(lambda: main_pid() == child, "systemd did not adopt the ready successor")
                    assert recorded(oldbin) == pid and response.read() == BODY[1:]
                until(lambda: not oldbin.exists(), "original did not finish draining")
                assert systemctl("is-active", service) == "active"
                assert systemctl("show", "-p", "NRestarts", "--value", service) == "0"
                assert fetch(port) == fetch(other) == b"third generation"
                path.write_text(config)
                systemctl("reload", service)
                assert main_pid() == child and fetch(port) == b"first generation"
                if activated:
                    systemctl("stop", name + ".socket")
                systemctl("stop", service)
                assert not Path(f"/run/{name}/barbican.pid").exists()
        except Exception:
            subprocess.run(["journalctl", "--no-pager", "-n", "50", "-u", service], check=False)
            raise
        finally:
            systemctl("stop", renew_timer, renew_service, name + ".socket", service, check=False)
            systemctl("clean", "--what=logs,state", service, check=False)
            if dropin.exists():
                (dropin / "activation.conf").unlink()
                dropin.rmdir()
            systemctl("clean", "--what=state", renew_timer, check=False)
            renew_file.unlink()
            timer_file.unlink()
            service_file.unlink()
            socket_file.unlink()
            systemctl("daemon-reload")
        print("Verified direct and activated systemd upgrades, rollback, MainPID transfer, intact download and successor reload.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", required=True, type=Path)
    main(parser.parse_args().barbican)
