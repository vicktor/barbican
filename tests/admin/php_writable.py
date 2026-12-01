"""Verify opt-in PHP pool write subtrees, scoped mode changes, and v3 recovery."""
import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acme"))
from certbot_webroot import ports, process


def run(binary, fpm):
    privileged = os.geteuid() == 0
    service = pwd.getpwuid(int(os.getenv("SUDO_UID", "1")) if privileged else os.geteuid())
    pool = pwd.getpwnam("nobody")
    if service.pw_uid in (0, pool.pw_uid):
        raise ValueError("the fixture needs distinct deployment and pool accounts")
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, ExitStack() as stack:
        base = Path(tmp).resolve()
        base.chmod(0o755)
        prefix, state, root = (base / name for name in ("conf", "state", "public"))
        uploads, code, nested = root / "uploads", root / "app", root / "app/cache"
        profiles = state / "fs-profiles"
        for directory in (prefix, prefix/"logs", prefix/"sites-available", prefix/"sites-enabled",
                          state, profiles, root, uploads, code, nested):
            directory.mkdir()
            if privileged:
                os.chown(directory, service.pw_uid, service.pw_gid)
        for directory in (state, profiles):
            directory.chmod(0o700)
        for directory in (root, code, nested):
            directory.chmod(0o775)
        if privileged:
            os.chown(uploads, pool.pw_uid, service.pw_gid)
            uploads.chmod(0o750)
        else:
            pool_groups = set(map(int, subprocess.check_output(["/usr/bin/id", "-G", pool.pw_name]).split()))
            group = min(set(os.getgroups()) & pool_groups)
            os.chown(uploads, -1, group)
            uploads.chmod(0o770)
        def mode(p):
            return stat.S_IMODE(p.stat().st_mode)
        original = [mode(p) for p in (root, code, nested, uploads)]
        (root / "index.html").write_bytes(b"ok")
        php = root / "write.php"
        php.write_text("""<?php
foreach (['uploads', 'app'] as $directory) {
    $probe = __DIR__ . '/' . $directory . '/pool-write-test';
    echo (int)(@file_put_contents($probe, 'written by PHP') !== false);
}
""")
        port, = ports(1)
        conf = prefix / "main.conf"
        conf.write_text("pid logs/test.pid; events {} http { access_log off; include sites-enabled/*.conf; }")
        shared = Path(__file__).resolve().parents[1] / "configs/shared"
        for filename in ("fastcgi.conf", "fastcgi_params"):
            (prefix/filename).write_bytes((shared/filename).read_bytes())
        site = prefix / "sites-available/app.test.conf"
        baseline = (f"# barbican:begin site v1\nserver {{ listen 127.0.0.1:{port}; server_name app.test; root {root};\n"
                    f"location ~ \\.php$ {{ include fastcgi.conf; fastcgi_pass unix:{base}/fpm.sock; }}\n}}\n"
                    "# barbican:end site\n").encode()
        site.write_bytes(baseline)
        if privileged:
            os.chown(site, service.pw_uid, service.pw_gid)
        (prefix / "sites-enabled/app.test.conf").symlink_to("../sites-available/app.test.conf")
        config = ["-p", str(prefix)+"/", "-c", conf]
        runner = (["setpriv", "--reuid", str(service.pw_uid), "--regid", str(service.pw_gid), "--init-groups"]
                  if privileged else [])
        # Use a private socket parent owned by the account that starts the daemon.
        control_dir = base/"control"
        control_dir.mkdir(mode=0o700)
        if privileged:
            os.chown(control_dir, service.pw_uid, service.pw_gid)
        env = dict(os.environ, BARBICAN_STATE_DIR=str(state), BARBICAN_CONTROL_SOCKET=str(control_dir/"ctl"))
        def cli(*args, ok=True):
            result = subprocess.run([*runner, binary, *args, *config, "--json"], env=env, capture_output=True, timeout=15)
            assert (result.returncode == 0) == ok, (args, result.stderr)
            return json.loads(result.stdout) if ok else result.stderr

        profile = profiles / "app.test.json"
        def declare(paths, **overrides):
            data = dict(version=1, pool_user=pool.pw_name, writable=list(map(str, paths)))
            profile.write_text(json.dumps(data | overrides))
            profile.chmod(0o600)
            if privileged:
                os.chown(profile, service.pw_uid, service.pw_gid)
        def secure(*args, ok=True):
            return cli("secure", "app.test", *args, ok=ok)
        for paths, overrides in [
            ([base], {}), ([root], {}), ([root/"absent"], {}), ([uploads, uploads], {}),
            ([uploads], {"version": 2}), ([uploads], {"pool_user": "root"}),
        ]:
            declare(paths, **overrides)
            secure("--only", "fs", "--dry-run", ok=False)
        declare([uploads])
        profile.chmod(0o644)
        secure("--only", "fs", "--dry-run", ok=False)
        profile.chmod(0o600)
        (code/"external").symlink_to(base)
        secure("--only", "fs", "--dry-run", ok=False)
        (code/"external").unlink()
        if privileged:
            owned = code/"pool-owned"
            owned.mkdir()
            os.chown(owned, pool.pw_uid, pool.pw_gid)
            secure("--only", "fs", "--dry-run", ok=False)
            owned.rmdir()
        php.chmod(0o666)
        secure("--only", "fs", "--dry-run", ok=False)
        php.chmod(0o644)
        preview = secure("--only", "fs", "--dry-run")
        assert str(nested) in preview["diff"] and str(uploads) not in preview["diff"]
        assert [mode(p) for p in (root,code,nested,uploads)] == original

        if fpm:
            assert privileged
            fc = base/"fpm.conf"
            fc.write_text(f"[global]\nerror_log={base}/fpm.log\n[fixture]\nlisten={base}/fpm.sock\n"
                          f"listen.owner={service.pw_name}\nlisten.mode=0600\nuser={pool.pw_name}\n"
                          "pm=static\npm.max_children=1\n")
            proc = subprocess.Popen([fpm, "-F", "-y", fc], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            def stop_pool():
                proc.terminate()
                proc.communicate(timeout=5)
            stack.callback(stop_pool)
            deadline = time.monotonic() + 5
            while not (base/"fpm.sock").exists():
                if proc.poll() is not None:
                    raise RuntimeError(proc.stderr.read().decode())
                assert time.monotonic() < deadline
                time.sleep(.025)
        stack.enter_context(process([*runner, binary, *config], port, base/"server.log", env))
        applied = secure("--only", "fs", "--yes")
        assert [mode(p) for p in (root,code,nested,uploads)] == [0o755,0o755,0o755,original[3]]
        if fpm:
            client = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                client.request("GET", "/write.php", headers={"Host":"app.test"})
                res = client.getresponse()
                result = res.status, res.read()
                assert result == (200, b"10"), (result, (base/"fpm.log").read_text(), (base/"server.log").read_text())
                probe = uploads / "pool-write-test"
                assert probe.read_bytes() == b"written by PHP" and probe.stat().st_uid == pool.pw_uid
                assert not (code / "pool-write-test").exists()
            finally:
                client.close()
        assert secure("--only", "fs", "--yes")["action"] == "unchanged"
        saved = base/"saved"
        nested.rename(saved)
        nested.mkdir()
        nested.chmod(0o755)
        cli("rollback", applied["id"], ok=False)
        assert mode(root) == mode(nested) == 0o755
        nested.rmdir()
        saved.rename(nested)
        assert secure("--undo", "fs", "--yes")["action"] == "undone"
        assert site.read_bytes() == baseline
        assert [mode(p) for p in (root,code,nested,uploads)] == original
        print("Verified private pool profile, writable subtree, nested mode repair, identity conflict and exact undo.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", required=True, type=Path)
    parser.add_argument("--php-fpm", type=Path)
    args = parser.parse_args()
    run(args.barbican, args.php_fpm)
