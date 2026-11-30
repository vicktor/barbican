#!/usr/bin/env python3
"""Exercise the packaged units with a real system manager on a disposable Linux host."""
import argparse
from http.client import HTTPConnection
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import uuid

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
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        config = (UNITS / "barbican.conf").read_text().replace("/run/barbican/", f"/run/{name}/").replace(
            "/var/log/barbican/", f"/var/log/{name}/").replace("/srv/barbican", str(base)).replace("18081", str(port))
        path = base / "barbican.conf"
        path.write_text(config)
        unit = (UNITS / "barbican.service").read_text().replace("/usr/local/bin/barbican", str(base / "barbican")).replace(
            "/etc/barbican", str(base)).replace("=barbican\n", "=" + name + "\n")
        service_file = unitdir / service
        socket_file = unitdir / (name + ".socket")
        dropin = unitdir / (service + ".d")
        service_file.write_text(unit)
        socket_file.write_text((UNITS / "barbican.socket").read_text().replace("18081", str(port)))

        def fetch(expected):
            conn = HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.request("GET", "/")
                response = conn.getresponse()
                assert response.status == 200 and response.read() == expected
            finally:
                conn.close()

        try:
            subprocess.run(["systemd-analyze", "verify", str(service_file), str(socket_file)], check=True)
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
                fetch(b"first generation")
                pid = int(systemctl("show", "-p", "MainPID", "--value", service))
                assert pid == int(Path(f"/run/{name}/barbican.pid").read_text())
                status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
                assert all(int(uid) > 0 for uid in status["Uid"].split())
                assert int(status["CapEff"], 16) == int(status["CapBnd"], 16) == 0
                assert int(status["NoNewPrivs"]) == 1
                path.write_text(config.replace("index.html;", "second.html;"))
                systemctl("reload", service)
                fetch(b"second generation")
                path.write_text("invalid_for_reload;")
                systemctl("reload", service, check=False)
                assert "Reload failed" in systemctl("show", "-p", "StatusText", "--value", service)
                fetch(b"second generation")
                if activated:
                    systemctl("stop", name + ".socket")
                systemctl("stop", service)
                assert not Path(f"/run/{name}/barbican.pid").exists()
        except Exception:
            subprocess.run(["journalctl", "--no-pager", "-n", "50", "-u", service], check=False)
            raise
        finally:
            systemctl("stop", name + ".socket", service, check=False)
            systemctl("clean", "--what=logs", service, check=False)
            if dropin.exists():
                (dropin / "activation.conf").unlink()
                dropin.rmdir()
            service_file.unlink()
            socket_file.unlink()
            systemctl("daemon-reload")
        print("Verified systemd notify-reload, direct and socket-activated startup, and unprivileged credentials.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", required=True, type=Path)
    main(parser.parse_args().barbican)
