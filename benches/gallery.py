#!/usr/bin/env python3
"""Benchmark the checked-out gallery using isolated local Barbican and nginx servers."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/compat"))
from static_http import running


def command(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--chrome", type=Path, default=Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))
    parser.add_argument("--barbican", type=Path, default=ROOT / "target/release/barbican")
    parser.add_argument("--connections", action="store_true",
                        help="measure active and idle persistent gallery connections")
    parser.add_argument("--nginx-workers", choices=("1", "auto"), default="1",
                        help="use the original one-worker nginx or its automatic worker count")
    opts = parser.parse_args()
    html = ROOT / "examples/static/html"
    paths = [html / "index.html", *sorted((html / "archivo").glob("*.jpg"))]
    assert len(paths) == 5
    files = {("/" if i == 0 else "/" + str(p.relative_to(html))): {
        "bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()
    } for i, p in enumerate(paths)}
    meta = {"revision": command("git", "-C", ROOT, "rev-parse", "HEAD"), "os": platform.platform(),
            "nginx": command(opts.nginx, "-v"), "chrome": command(opts.chrome, "--version"),
            "nginx_workers": opts.nginx_workers, "node": command("node", "-v"), "rustc": command("rustc", "-V"),
            "binary_sha256": hashlib.sha256(opts.barbican.read_bytes()).hexdigest()}
    if sys.platform == "darwin":
        for key in ("machdep.cpu.brand_string", "hw.logicalcpu", "hw.memsize"):
            meta[key] = command("sysctl", "-n", key)
    with tempfile.TemporaryDirectory(prefix="barbican-bench-") as tmp, ExitStack() as stack:
        urls = {}
        for name, binary in [("Barbican", opts.barbican), ("nginx", opts.nginx)]:
            prefix = Path(tmp) / name
            (prefix / "logs").mkdir(parents=True)
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                port = reserve.getsockname()[1]
            conf = (ROOT / "examples/static/nginx.conf").read_text().replace(":18081;", f":{port};")
            conf = conf.replace("root html;", f'root "{html}";')
            if name == "nginx":
                conf = f"worker_processes {opts.nginx_workers};\n" + conf.replace("http {", "http {\n    access_log off;")
            (prefix / "nginx.conf").write_text(conf)
            args = [str(binary.resolve()), "-p", str(prefix) + "/", "-c", "nginx.conf"]
            if name == "nginx":
                args += ["-g", "daemon off; master_process off;" if opts.nginx_workers == "1" else "daemon off;"]
            stack.enter_context(running(args, port, name.lower()))
            urls[name] = f"http://127.0.0.1:{port}"
        client_command = ([sys.executable, str(ROOT / "benches/connections.py")] if opts.connections
                          else ["node", str(ROOT / "benches/gallery.mjs")])
        if opts.connections:
            meta["python"] = platform.python_version()
        client = subprocess.run(client_command,
                                input=json.dumps({"urls": urls, "files": files, "chrome": str(opts.chrome),
                                                  "profile": str(Path(tmp) / "chrome")}),
                                text=True, stdout=subprocess.PIPE, check=True, timeout=180)
        print(json.dumps({"metadata": meta, "assets": files, **json.loads(client.stdout)}, indent=2))


if __name__ == "__main__":
    main()
