"""Verify the confined packaged control endpoint on a disposable systemd runner."""
import argparse
import grp
import json
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import tempfile
import uuid

from systemd import UNITS, fetch, systemctl
from sandbox import port


def exercise(binary):
    ctl = Path("/run/barbican/control.sock")
    if ctl.parent.exists():
        raise RuntimeError("the packaged runtime directory is already in use")
    name = "bc-control-" + uuid.uuid4().hex[:8]
    service = name + ".service"
    unit = Path("/run/systemd/system") / service
    group = grp.getgrnam("barbican").gr_gid
    outsider = pwd.getpwnam("nobody")
    listen = port()
    with tempfile.TemporaryDirectory(dir="/opt", prefix=name) as tmp:
        base = Path(tmp)
        base.chmod(0o755)
        exe = base / "barbican"
        shutil.copy2(binary, exe)
        for folder in ("conf", "html", "other"):
            (base / folder).mkdir()
        (base / "html/first.html").write_bytes(b"first")
        (base / "html/second.html").write_bytes(b"second")
        conf = base / "conf/barbican.conf"
        config = (UNITS / "barbican.conf").read_text().replace("/usr/share/barbican/html", str(base / "html")).replace(
            "/var/log/barbican/", f"/var/log/{name}/").replace("18081;", f"{listen};").replace("index.html;", "first.html;")
        conf.write_text("barbican_sandbox on;\n" + config)
        unit.write_text((UNITS / "barbican.service").read_text().replace("/usr/sbin/barbican", str(exe))
                        .replace("/etc/barbican", str(base / "conf")).replace("%t/%N/", "%t/barbican/")
                        .replace("LogsDirectory=barbican", f"LogsDirectory={name}")
                        .replace("StateDirectory=barbican", f"StateDirectory={name}"))

        def call(op, *, user=0, gid=0, groups=(), success=True):
            result = subprocess.run([exe, "control", op, "--json"], capture_output=True, timeout=8,
                                    user=user, group=gid, extra_groups=groups)
            assert (result.returncode == 0) == success, (op, result.stdout, result.stderr)
            return json.loads(result.stdout) if result.stdout else None

        # Create a disposable local operator whose primary group is unrelated.
        operator = "bcop" + uuid.uuid4().hex[:8]
        subprocess.run(["useradd", "--system", "--no-create-home", "-g", str(outsider.pw_gid),
                        "-G", "barbican", operator], check=True)
        try:
            systemctl("daemon-reload")
            systemctl("start", service)
            pid = int(systemctl("show", "-p", "MainPID", "--value", service))
            initial = call("status")
            assert (initial["pid"], initial["generation"], fetch(listen)) == (pid, 1, b"first")
            assert stat.S_IMODE(ctl.stat().st_mode) == 0o660 and ctl.stat().st_gid == group
            uid = pwd.getpwnam(operator).pw_uid
            assert call("status", user=uid, gid=outsider.pw_gid, groups=[group])["instance"] == initial["instance"]
            call("status", user=outsider.pw_uid, gid=outsider.pw_gid, success=False)

            conf.write_text(conf.read_text().replace("first.html;", "second.html;"))
            reply = call("reload", user=uid, gid=outsider.pw_gid, groups=[group])
            assert (reply["instance"], reply["generation"], fetch(listen)) == (initial["instance"], 2, b"second")
            good = conf.read_text()
            conf.write_text(good.replace(str(base / "html"), str(base / "other")))
            failed = call("reload", success=False)
            assert (failed["outcome"], failed["generation"], fetch(listen)) == ("reload_failed", 2, b"second")
            assert "requires a restart" in subprocess.run(
                ["journalctl", "--no-pager", "-u", service], check=True, capture_output=True, text=True).stdout
            conf.write_text(good.replace("second.html;", "first.html;"))
            systemctl("reload", service)
            assert (call("status")["generation"], fetch(listen)) == (3, b"first")
            assert systemctl("show", "-p", "NRestarts", "--value", service) == "0"
            systemctl("stop", service)
            assert not ctl.is_symlink()
            print("Confined packaged service: authenticated status, RPC reload, rejected new grants and systemctl reload passed.")
        except BaseException:
            subprocess.run(["journalctl", "--no-pager", "-n", "60", "-u", service], check=False)
            subprocess.run(["journalctl", "--no-pager", "-k", "-n", "5", "-g", "SECCOMP|type=1326"], check=False)
            raise
        finally:
            systemctl("stop", service, check=False)
            systemctl("clean", "--what=logs,state", service, check=False)
            unit.unlink()
            systemctl("daemon-reload")
            subprocess.run(["userdel", operator], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", required=True, type=Path)
    exercise(parser.parse_args().barbican)
