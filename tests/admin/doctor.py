"""Exercise local health diagnostics without creating administration state or starting services."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acme"))
from certbot_webroot import ports, process


def run(binary):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        (base / "logs").mkdir()
        (base / "public").mkdir()
        assets = base / "alias-assets"
        assets.mkdir(mode=0o755)
        private = base / "accounts"
        private.mkdir(mode=0o700)
        users = private / "users"
        # This marker must never be copied into a diagnostic.
        marker = b"private-account-fixture"
        users.write_bytes(marker)
        users.chmod(0o640)
        selected = base / "selected"
        selected.symlink_to(private, target_is_directory=True)
        conf = base / "main.conf"
        (http,) = ports(1)
        conf.write_text(
            f"pid logs/server.pid; error_log stderr; events {{}} http {{ access_log off; server {{ listen 127.0.0.1:{http}; root public; auth_basic Staff; auth_basic_user_file selected/users; location /assets/ {{ alias alias-assets/; }} }} }}"
        )
        config = ["-p", str(base) + "/", "-c", conf]
        state = base / "state"
        env = dict(
            os.environ, BARBICAN_STATE_DIR=str(state), BARBICAN_CONTROL_SOCKET=str(base / "ctl")
        )

        def doctor(ok):
            result = subprocess.run(
                [binary, "doctor", *config, "--json"], env=env, capture_output=True, timeout=10
            )
            assert result.returncode == (0 if ok else 1), result.stderr
            report = json.loads(result.stdout)
            assert report["healthy"] == ok
            return {r["check"]: r for r in report["checks"]}

        before = conf.read_bytes()
        stopped = doctor(False)
        assert stopped["control"]["status"] == "error" and stopped["listener"]["status"] == "error"
        assert not state.exists() and not (base / "logs/server.pid").exists()
        with process([binary, *config], http, base / "server.log", env):
            healthy = doctor(True)
            assert healthy["control"]["status"] == "ok" and healthy["listener"]["status"] == "ok"
            assert healthy["certificate"]["status"] == "info"
            def password_check(status, ok):
                result = subprocess.run([binary, "doctor", *config, "--json"], env=env, capture_output=True, timeout=10)
                assert marker not in result.stdout + result.stderr and (result.returncode == 0) == ok
                rows = [r for r in json.loads(result.stdout)["checks"] if r["check"] == "auth_basic_user_file"]
                assert len(rows) == 1 and rows[0]["status"] == status, rows
                return rows[0]["detail"]

            password_check("ok", True)
            users.chmod(0o644)
            password_check("warning", True)
            users.chmod(0o666)
            password_check("error", False)
            assert users.read_bytes() == marker and users.stat().st_mode & 0o777 == 0o666
            users.chmod(0o640)
            (assets / "users").write_bytes(marker)
            (assets / "users").chmod(0o600)
            selected.unlink()
            selected.symlink_to(assets, target_is_directory=True)
            assert "inside a configured document root or alias" in password_check("error", False)
            selected.unlink()
            selected.symlink_to(private, target_is_directory=True)
            link = private / "saved"
            users.rename(link)
            password_check("error", False)
            users.symlink_to(link)
            password_check("error", False)
            users.unlink()
            os.link(link, users)
            password_check("error", False)
            link.unlink()
            password_check("ok", True)
            def directory_rows(ok):
                result = subprocess.run([binary, "doctor", *config, "--json"], env=env, capture_output=True, timeout=10)
                assert result.returncode == (0 if ok else 1)
                return {r["detail"].split(": ", 1)[0]: r["status"] for r in json.loads(result.stdout)["checks"]
                        if r["check"] == "content_directory_mode"}
            public = base / "public"
            public.chmod(0o755)
            assert directory_rows(True) == {str(public): "ok", str(assets): "ok"}
            assets.chmod(0o775)
            assert directory_rows(True)[str(assets)] == "warning"
            assets.chmod(0o777)
            assert directory_rows(False)[str(assets)] == "error" and assets.stat().st_mode & 0o777 == 0o777
            assets.rename(base / "moved")
            assets.symlink_to(base / "moved", target_is_directory=True)
            assert directory_rows(False)[str(assets)] == "error" and assets.is_symlink()
            assets.unlink()
            assert directory_rows(False)[str(assets)] == "error"
            (base / "moved").rename(assets)
            assets.chmod(0o755)
            assert directory_rows(True)[str(assets)] == "ok"
            state.mkdir(mode=0o700)
            state.chmod(0o755)
            assert doctor(False)["state_permissions"]["status"] == "error"
            state.chmod(0o700)
            record = state / "history/tx-test"
            record.mkdir(parents=True, mode=0o700)
            record.parent.chmod(0o700)
            manifest = record / "manifest.json"
            manifest.write_text('{"version":2,"id":"tx-test","status":"prepared"}')
            manifest.chmod(0o600)
            assert "tx-test" in doctor(False)["history"]["detail"]
        conf.write_bytes(b"events {")
        assert doctor(False)["configuration"]["status"] == "error"
        assert not (base / "logs/server.pid").exists()
        conf.write_bytes(before)
        print(
            "Doctor verified htpasswd placement and modes, content directories, service health and pending recovery."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", type=Path, required=True)
    run(parser.parse_args().barbican)
