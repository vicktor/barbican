"""Verify scoped v3 directory permissions, identity conflicts and rollback through the CLI."""
import argparse
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acme"))
from certbot_webroot import ports, process


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def run(args):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        base = Path(tmp).resolve()
        prefix = base / "conf"
        prefix.mkdir()
        state = base / "private"
        for folder in ("logs", "sites-available", "sites-enabled"):
            (prefix / folder).mkdir()
        content = base / "www"
        content.mkdir()
        roots = [content / "app", content / "assets"]
        for root, initial in zip(roots, (0o775, 0o777)):
            root.mkdir()
            root.chmod(initial)
            (root / "index.html").write_text(root.name)
        uploads = roots[0] / "uploads"
        uploads.mkdir()
        uploads.chmod(0o770)
        (port,) = ports(1)
        conf = prefix / "main.conf"
        conf.write_text(f"pid logs/daemon.pid; events {{}} http {{ access_log off; include sites-enabled/*.conf; }}")
        site = prefix / "sites-available/app.test.conf"
        data = (f"# barbican:begin site v1\nserver {{ listen 127.0.0.1:{port}; server_name app.test;\n"
                f"root \"{roots[0]}\"; location /assets/ {{ alias \"{roots[1]}/\"; }}\n}}\n# barbican:end site\n").encode()
        site.write_bytes(data)
        (prefix / "sites-enabled/app.test.conf").symlink_to("../sites-available/app.test.conf")
        config = ["-p", str(prefix) + "/", "-c", conf]
        env = dict(os.environ, BARBICAN_STATE_DIR=str(state), BARBICAN_CONTROL_SOCKET=str(base / "control"))

        def cli(*command, ok=True):
            result = subprocess.run([args.barbican, *command, *config, "--json"], env=env, capture_output=True, timeout=12)
            assert (result.returncode == 0) == ok, (command, result.stderr)
            if ok:
                return json.loads(result.stdout)

        def secure(*args_, ok=True):
            return cli("secure", "app.test", *args_, ok=ok)

        def verify():
            for uri, body in (("/", b"app"), ("/assets/", b"assets")):
                conn = HTTPConnection("127.0.0.1", port, timeout=4)
                try:
                    conn.request("GET", uri, headers={"Host": "app.test"})
                    res = conn.getresponse()
                    assert res.status == 200 and res.read() == body
                finally:
                    conn.close()

        preview = secure("--only", "fs", "--dry-run")
        assert "0775 -> 0755" in preview["diff"] and "0777 -> 0755" in preview["diff"]
        assert not state.exists() and site.read_bytes() == data
        neighbor = site.with_name("neighbor.test.conf")
        neighbor.write_bytes(data.replace(b"app.test", b"neighbor.test"))
        secure("--only", "fs", "--dry-run", ok=False)
        neighbor_link = prefix / "sites-enabled/neighbor.test.conf"
        neighbor_link.symlink_to("../sites-available/neighbor.test.conf")
        secure("--only", "fs", "--dry-run", ok=False)
        assert [mode(r) for r in roots] == [0o775, 0o777] and not state.exists()
        neighbor_link.unlink()
        neighbor.unlink()
        original = [root.stat() for root in roots]
        with process([args.barbican, *config], port, base / "server.log", env):
            applied = secure("--only", "fs", "--yes")
            key = applied["id"]
            secured = site.read_bytes()
            assert [mode(r) for r in roots] == [0o755, 0o755] and mode(uploads) == 0o770
            assert key.encode() in secured and secure("--only", "fs", "--yes")["action"] == "unchanged"
            verify()
            record = json.loads((state / "history" / key / "manifest.json").read_text())
            assert record["version"] == 3 and record["status"] == "committed"
            for root, stamp in zip(roots, original):
                entry, = [e for e in record["permissions"] if os.fsdecode(bytes(e["path"])) == str(root)]
                for side, expected in (("before", stat.S_IMODE(stamp.st_mode)), ("after", 0o755)):
                    assert entry[side]["created"] == entry["before"]["created"]
                    assert {k: v for k, v in entry[side].items() if k != "created"} == dict(device=stamp.st_dev, inode=stamp.st_ino,
                                               uid=stamp.st_uid, gid=stamp.st_gid, mode=expected)
            spare = content / "spare"
            roots[1].rename(spare)
            roots[1].mkdir()
            roots[1].chmod(0o755)
            for cmd in (("rollback", key), ("secure", "app.test", "--undo", "fs", "--yes")):
                cli(*cmd, ok=False)
                assert [mode(r) for r in roots] == [0o755, 0o755] and mode(spare) == 0o755
                assert site.read_bytes() == secured
            roots[1].rmdir()
            roots[1].symlink_to(spare, target_is_directory=True)
            cli("rollback", key, ok=False)
            assert mode(spare) == 0o755
            roots[1].unlink()
            spare.rename(roots[1])
            roots[0].chmod(0o750)
            cli("rollback", key, "--dry-run", ok=False)
            roots[0].chmod(0o755)
            assert cli("rollback", key, "--dry-run")["action"] == "would_restore"
            assert cli("rollback", key)["action"] == "rolled_back"
            assert site.read_bytes() == data and [mode(r) for r in roots] == [0o775, 0o777]
            secure("--only", "fs", "--yes")
            secure("--only", "headers", "--yes")
            undo = secure("--undo", "fs", "--yes")
            assert b"secure headers v1" in site.read_bytes() and [mode(r) for r in roots] == [0o775, 0o777]
            cli("rollback", undo["id"])
            assert [mode(r) for r in roots] == [0o755, 0o755]
            secure("--undo", "--yes")
            assert site.read_bytes() == data and [mode(r) for r in roots] == [0o775, 0o777]
            assert secure("--undo", "--yes")["action"] == "unchanged"
            verify()
        with process([args.nginx, *config, "-g", "daemon off;"], port, base / "nginx.log"):
            verify()
    print("V3 permission snapshots, scoped undo, full rollback and replacement refusal passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, required=True, type=Path)
    run(parser.parse_args())
