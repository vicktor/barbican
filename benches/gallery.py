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
from static_http import fetch, running


def command(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--chrome", type=Path, default=Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))
    parser.add_argument("--barbican", type=Path, default=ROOT / "target/release/barbican")
    parser.add_argument("--connections", action="store_true",
                        help="measure active and idle persistent gallery connections")
    parser.add_argument("--compare-barbican", type=Path, metavar="OLD_BINARY",
                        help="compare two Barbican builds and nginx (default: 256 active connections)")
    parser.add_argument("--compare-active", nargs="+", type=int, choices=(32, 128, 256),
                        help="connection counts to measure in each three-server round")
    parser.add_argument("--long-bursts", action="store_true",
                        help="download 30 galleries per connection in the three-server comparison")
    parser.add_argument("--nginx-workers", choices=("1", "auto"), default="1",
                        help="use the original one-worker nginx or its automatic worker count")
    opts = parser.parse_args()
    if opts.long_bursts and not opts.compare_barbican:
        parser.error("--long-bursts requires --compare-barbican")
    if opts.compare_active and not opts.compare_barbican:
        parser.error("--compare-active requires --compare-barbican")
    compare_active = list(dict.fromkeys(opts.compare_active or [256]))
    connections = opts.connections or opts.compare_barbican is not None
    html = ROOT / "examples/static/html"
    paths = [html / "index.html", *sorted((html / "archivo").glob("*.jpg"))]
    assert len(paths) == 5
    files = {("/" if i == 0 else "/" + str(p.relative_to(html))): {
        "bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()
    } for i, p in enumerate(paths)}
    meta = {"revision": command("git", "-C", ROOT, "rev-parse", "HEAD"), "os": platform.platform(),
            "nginx": command(opts.nginx, "-v"),
            "nginx_workers": opts.nginx_workers, "rustc": command("rustc", "-V"),
            "binary_sha256": hashlib.sha256(opts.barbican.read_bytes()).hexdigest()}
    if connections:
        meta["python"] = platform.python_version()
    else:
        meta.update(chrome=command(opts.chrome, "--version"), node=command("node", "-v"))
    if sys.platform == "darwin":
        for key in ("machdep.cpu.brand_string", "hw.logicalcpu", "hw.memsize"):
            meta[key] = command("sysctl", "-n", key)
    with tempfile.TemporaryDirectory(prefix="barbican-bench-") as tmp, ExitStack() as stack:
        urls = {}
        servers = [("Barbican", opts.barbican), ("nginx", opts.nginx)]
        if opts.compare_barbican:
            servers.append(("previous", opts.compare_barbican))
            meta["previous_binary_sha256"] = hashlib.sha256(opts.compare_barbican.read_bytes()).hexdigest()
        for name, binary in servers:
            prefix = Path(tmp) / name
            (prefix / "logs").mkdir(parents=True)
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                port = reserve.getsockname()[1]
            conf = (ROOT / "examples/static/nginx.conf").read_text().replace(":18081;", f":{port};")
            conf = conf.replace("root html;", f'root "{html}";')
            if name == "nginx":
                conf = f"worker_processes {opts.nginx_workers};\n" + conf
            no_log = conf.replace("http {", "http {\n    access_log off;")
            (prefix / "nginx.conf").write_text(no_log)
            args = [str(binary.resolve()), "-p", str(prefix) + "/", "-c", "nginx.conf"]
            if name == "nginx":
                args += ["-g", "daemon off; master_process off;" if opts.nginx_workers == "1" else "daemon off;"]
            if name == "previous":
                # Older binaries predate access logging and reject its directive.
                check = subprocess.run([*args, "-t"], capture_output=True, timeout=5)
                if check.returncode and b'"access_log": unsupported directive' in check.stderr:
                    (prefix / "nginx.conf").write_text(conf)
                else:
                    check.check_returncode()
            stack.enter_context(running(args, port, "nginx" if name == "nginx" else "barbican"))
            if opts.compare_barbican:
                for path, asset in files.items():
                    status, _, body = fetch(port, "GET", path)
                    if status != 200 or hashlib.sha256(body).hexdigest() != asset["sha256"]:
                        raise ValueError(f"{name} failed gallery preflight for {path}")
                if name == "nginx" and opts.nginx_workers == "auto":
                    master = (prefix / "logs/nginx.pid").read_text().strip()
                    children = command("ps", "-axo", "ppid=,command=").splitlines()
                    meta["nginx_workers_observed"] = sum(
                        row.strip().split(maxsplit=1) == [master, "nginx: worker process"] for row in children)
                    if not meta["nginx_workers_observed"]:
                        raise ValueError("failed to identify nginx workers")
            urls[name] = f"http://127.0.0.1:{port}"
        client_command = ([sys.executable, str(ROOT / "benches/connections.py")] if connections
                          else ["node", str(ROOT / "benches/gallery.mjs")])
        client = subprocess.run(client_command,
                                input=json.dumps({"urls": urls, "files": files, "chrome": str(opts.chrome),
                                                  "long_bursts": opts.long_bursts,
                                                  "compare_active": compare_active,
                                                  "profile": str(Path(tmp) / "chrome")}),
                                text=True, stdout=subprocess.PIPE, check=True, timeout=180 * len(compare_active))
        print(json.dumps({"metadata": meta, "assets": files, **json.loads(client.stdout)}, indent=2))


if __name__ == "__main__":
    main()
