"""Assess nginx source trees without changing their files or starting a service."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def snapshot(base):
    return {
        p.relative_to(base): (p.lstat().st_mode, p.lstat().st_mtime_ns, p.read_bytes())
        for p in base.rglob("*")
        if p.is_file()
    }


def run(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "logs").mkdir()
        (base / "conf.d").mkdir()
        conf = base / "nginx.conf"
        inc = base / "conf.d/site.conf"
        rows = base / "types.conf"
        rows.write_text("application/x-private-MIGRATION_SECRET sample;\n")
        conf.write_text(
            "worker_processes auto; events {}\n"
            'http { types { include types.conf; } root "."; include conf.d/*.conf; }\n'
        )
        original = (
            "server { listen 127.0.0.1:8123; server_name app.test; return 200 MIGRATION_SECRET; }\n"
        )
        inc.write_text(original)

        def migrate(ok):
            before = snapshot(base)
            result = subprocess.run(
                [args.barbican, "migrate", "--from", base, "--json", "--dry-run"],
                capture_output=True,
            )
            assert result.returncode == (0 if ok else 1), result.stderr
            assert snapshot(base) == before
            assert b"MIGRATION_SECRET" not in result.stdout + result.stderr
            report = json.loads(result.stdout)
            assert report["configuration_compiles"] == ok
            return report

        def nginx_accepts():
            result = subprocess.run(
                [args.nginx, "-p", str(base) + "/", "-c", conf, "-t"], capture_output=True
            )
            assert result.returncode == 0, result.stderr

        nginx_accepts()
        report = migrate(True)
        assert set(report["sources"]) == {str(conf), str(inc), str(rows)}
        by_name = {}
        for row in report["directives"]:
            by_name.setdefault(row["directive"], []).append(row)
        assert set(by_name) == {
            "worker_processes",
            "events",
            "http",
            "types",
            "include",
            "root",
            "server",
            "listen",
            "server_name",
            "return",
        }
        assert by_name["worker_processes"][0]["matrix_status"] == "ignored"
        assert (
            len(by_name["include"]) == 2
            and by_name["include"][0]["column"] != by_name["include"][1]["column"]
        )
        assert by_name["return"][0]["file"] == str(inc) and report["blocking_error"] is None
        inc.write_text(original.replace("return 200", "autoindex off; gzip on; return 200"))
        nginx_accepts()
        report = migrate(False)
        assert {
            r["directive"] for r in report["directives"] if r["matrix_status"] == "unsupported"
        } == {"gzip"}
        assert any(r["directive"] == "autoindex" and r["matrix_status"] == "supported_within_scope"
                   for r in report["directives"])
        inc.write_text(original.replace("127.0.0.1:8123", "8123"))
        nginx_accepts()
        report = migrate(False)
        error = report["blocking_error"]
        assert error["source"]["file"] == str(inc) and "numeric loopback" in error["message"]
        assert all(r["matrix_status"] != "unsupported" for r in report["directives"])
        # The installed config may explicitly request lenient testing. Assessment stays strict.
        conf.write_text("barbican_compat lenient;\n" + conf.read_text())
        assert migrate(False)["blocking_error"]["source"]["file"] == str(inc)
        inc.write_text("}\n")
        error = migrate(False)["blocking_error"]
        assert error["source"]["file"] == str(inc) and error["source"]["line"] == 1
        print(
            "Read-only assessment located includes, ignored settings and strict blockers across nginx configurations."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, type=Path, required=True)
    run(parser.parse_args())
