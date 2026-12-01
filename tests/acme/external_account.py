"""Issue and renew through a real CA requiring external account binding."""
import argparse
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import tempfile

from certbot_webroot import authority, ports, process
from managed_certificates import snapshot


def exercise(args):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-eab-") as tmp, ExitStack() as stack:
        base = Path(tmp)
        port, https_port, migrated_port = ports(3)
        (base / "html").mkdir()
        (base / "html/index.html").write_text("ready")
        (base / "logs").mkdir()
        host = "bound.example.test"
        config = base / "site.conf"
        migrated = "migrated-bound.example.test"
        config.write_text("events {} http { " + "".join(
            f"server {{ listen 127.0.0.1:{port}; server_name {name}; root html; }}" for name in (host, migrated)) + "}")
        ctl = base / "control.sock"
        common = ["-p", base, "-c", config]
        stack.enter_context(process([args.barbican, *common], port, base / "daemon.log",
                                    dict(os.environ, BARBICAN_CONTROL_SOCKET=str(ctl))))
        secret = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=")
        keys = {kid: base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
                for kid in ("certbot", "new-native")}
        keys["account-one"] = secret.decode()
        directory, trust = stack.enter_context(authority(base, args.pebble, args.challtestsrv, port, https_port,
                                                         eab_keys=keys))
        state = base / "state"
        def command(*op, success=True):
            result = subprocess.run([args.barbican, "cert", *op, *common, "--state-dir", state,
                                     "--socket", ctl, "--json"], capture_output=True, timeout=60)
            assert all(value.encode() not in result.stderr + result.stdout for value in keys.values())
            assert (result.returncode == 0) == success, result.stderr
            if success:
                return json.loads(result.stdout)["certificates"][0]["action"]
            return result.stderr

        issue = ["issue", host, "--ca", directory, "--ca-bundle", trust, "--https-port", str(https_port)]
        assert b"external account binding" in command(*issue, success=False)
        path = base / "eab.key"
        path.write_bytes(secret)
        path.chmod(0o644)
        options = ["--eab-kid", "account-one", "--eab-key-file", path]
        command(*issue, *options, success=False)
        account_key = next(state.glob("acme/*/eab-*/key.pk8"))
        original = account_key.read_bytes()
        path.chmod(0o600)
        path.write_bytes(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"="))
        command(*issue, *options, success=False)
        path.write_bytes(secret)
        assert command(*issue, *options) == "issued"
        profile = (base / "managed-certificates" / (host + ".json")).read_bytes()
        assert secret not in profile and str(path).encode() in profile
        path.unlink()
        assert command("renew", host, "--force") == "renewed"
        assert account_key.read_bytes() == original
        assert command("revoke", host) == "revoked"
        source = base / "certbot"
        settings = base / "reference.ini"
        settings.touch(mode=0o600)
        settings.write_text("eab-kid = certbot\neab-hmac-key = " + keys["certbot"] + "\n")
        env = dict(os.environ, REQUESTS_CA_BUNDLE=str(trust), NO_PROXY="127.0.0.1,localhost")
        subprocess.run([args.certbot, "certonly", "--config", settings, "--webroot", "-w", base / "html",
                        "--non-interactive", "--server", directory, "--agree-tos", "--register-unsafely-without-email",
                        "--config-dir", source, "--work-dir", base / "work", "--logs-dir", base / "cb-logs",
                        "-d", migrated], check=True, capture_output=True, timeout=60, env=env)
        original = snapshot(source)
        path.touch(mode=0o600)
        path.write_text(keys["new-native"])
        imp = ["import", "--from-certbot", source, "--ca-bundle", trust, "--https-port", str(migrated_port),
               "--eab-kid", "new-native", "--eab-key-file", path]
        command(*imp, success=False)
        command(*imp, "--ca", "https://127.0.0.1/wrong-directory", success=False)
        assert command(*imp, "--ca", directory) == "imported"
        assert command("renew", migrated, "--force") == "renewed"
        path.unlink()
        assert command("renew", migrated, "--force") == "renewed"
        assert command("revoke", migrated) == "revoked" and snapshot(source) == original
    print("Pebble required a valid external account binding. Renewal and revocation restored the same account key.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "pebble", "challtestsrv", "certbot"):
        parser.add_argument("--" + tool, required=True, type=Path)
    exercise(parser.parse_args())
