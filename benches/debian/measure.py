"""Measure the gallery and the 1 KiB HTTP/1.1 release workload in Debian."""
import argparse
import asyncio
from contextlib import ExitStack
import hashlib
from itertools import permutations
import json
import os
from pathlib import Path
import platform
import resource
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benches"))
sys.path.insert(0, str(ROOT / "tests/compat"))
from connections import trial
from static_http import fetch, running


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_revision():
    return os.environ.get("BARBICAN_BENCH_REVISION") or subprocess.check_output(
        ["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()


def measure_small(url, active, seconds):
    args = ["wrk", "-t2", f"-c{active}", f"-d{seconds}s", "--timeout", "4s",
            "-s", str(Path(__file__).with_name("wrk.lua")), url + "/small.bin"]
    text = subprocess.check_output(args, timeout=seconds + 12, text=True)
    row, = (line.split()[1:] for line in text.splitlines() if line.startswith("RESULT "))
    count, duration_us, p95_us, p99_us, checked, invalid, *errors = map(int, row)
    if count <= 0 or checked != count or invalid or any(errors):
        raise RuntimeError(f"unusable 1 KiB trial at {active} connections: {text}")
    return {"requests": count, "seconds": duration_us / 1e6, "p95_ms": p95_us / 1000, "p99_ms": p99_us / 1000,
            "per_second": count * 1e6 / duration_us, "checked": checked, "invalid": invalid, "errors": dict(zip(("connect", "read", "write", "status", "timeout"), errors, strict=True))}


def measure_gallery(url, active, assets):
    async def run():
        async with asyncio.timeout(90):
            return await trial(url, active, 0, assets)
    return asyncio.run(run())


def start(stack, name, binary, base, html):
    prefix = base / name
    (prefix / "logs").mkdir(parents=True)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    config = (ROOT / "examples/static/nginx.conf").read_text().replace(":18081;", f":{port};")
    config = config.replace("root html;", f'root "{html}";').replace("http {", "http {\n    access_log off;")
    if name == "nginx":
        config = "worker_processes auto;\n" + config
    (prefix / "server.conf").write_text(config)
    args = [str(binary), "-p", str(prefix) + "/", "-c", "server.conf"]
    if name == "nginx":
        args += ["-g", "daemon off;"]
    proc = stack.enter_context(running(args, port, "nginx" if name == "nginx" else "barbican"))
    return port, proc.pid


def process_cpu(pids):
    ticks = 0
    for pid in pids:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        ticks += int(fields[11]) + int(fields[12])  # utime and stime
    return ticks / os.sysconf("SC_CLK_TCK")


def client_cpu():
    cost = [resource.getrusage(which) for which in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)]
    return sum(c.ru_utime + c.ru_stime for c in cost)


def cpu_models():
    fields = {"vendor_id", "model name", "cpu family", "model", "stepping",
              "CPU implementer", "CPU architecture", "CPU variant", "CPU part", "CPU revision"}
    models = []
    for cpu in Path("/proc/cpuinfo").read_text().split("\n\n"):
        model = {}
        for line in cpu.splitlines():
            key, _, value = line.partition(":")
            if key.strip() in fields:
                model[key.strip()] = value.strip()
        if model and model not in models:
            models.append(model)
    return models


def summary(rows, names):
    results = []
    for case in ("gallery", "1KiB"):
        for active in (32, 128, 256):
            result = {"workload": case, "active": active}
            for name in names:
                rates = [r["per_second"] for r in rows if
                         (r["workload"], r["active"], r["server"]) == (case, active, name)]
                result[name] = {"median": statistics.median(rates), "min": min(rates), "max": max(rates)}
            result["ratio"] = result["barbican"]["median"] / result["nginx"]["median"]
            if "control" in names:
                result["relative_to_control"] = result["barbican"]["median"] / result["control"]["median"]
            results.append(result)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", type=Path, default=ROOT / "target/release/barbican")
    parser.add_argument("--nginx", type=Path, default=Path("/opt/reference/nginx-1.28.0/objs/nginx"))
    parser.add_argument("--control", type=Path, help="previous Barbican executable for a same-host comparison")
    parser.add_argument("--smoke", action="store_true", help="one short round per server for harness validation")
    opts = parser.parse_args()
    binaries = {"barbican": opts.barbican.resolve(), "nginx": opts.nginx.resolve()}
    if opts.control:
        binaries["control"] = opts.control.resolve()
    names = tuple(binaries)
    if opts.smoke:
        orders = [names[i:] + names[:i] for i in range(len(names))]
    else:
        orders = list(permutations(names))
        if len(names) == 2:
            orders *= 3
    seconds = 1 if opts.smoke else 5
    meta = {"revision": source_revision(), "debian": platform.freedesktop_os_release()["PRETTY_NAME"],
            "machine": platform.machine(), "kernel": platform.release(),
            "allowed_cpus": sorted(os.sched_getaffinity(0)), "cpu_models": cpu_models(), "rounds": len(orders),
            "cpu_quota": Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
            "smoke": opts.smoke, "wrk_seconds": seconds, "wrk_threads": 2,
            "wrk": subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", "wrk"], text=True),
            "python": platform.python_version(),
            "nginx": subprocess.check_output([binaries["nginx"], "-v"], stderr=subprocess.STDOUT, text=True).strip(),
            "binary_sha256": {name: sha256(path) for name, path in binaries.items()}}
    if opts.control:
        meta["control_revision"] = os.environ.get("BARBICAN_CONTROL_REVISION")
    rows = []
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        base = Path(tmp)
        html = base / "html"
        shutil.copytree(ROOT / "examples/static/html", html)
        assets = {"/" if path.name == "index.html" else "/" + str(path.relative_to(html)):
                  {"bytes": path.stat().st_size, "sha256": sha256(path)}
                  for path in [html / "index.html", *sorted((html / "archivo").glob("*.jpg"))]}
        if len(assets) != 5:
            raise RuntimeError("expected gallery HTML and four JPEGs")
        (html / "small.bin").write_bytes(b"x" * 1024)
        urls, server_pids = {}, {}
        for name, binary in binaries.items():
            port, pid = start(stack, name, binary, base, html)
            server_pids[name] = [pid]
            urls[name] = f"http://127.0.0.1:{port}"
            for path, digest in {**{p: a["sha256"] for p, a in assets.items()},
                                 "/small.bin": sha256(html / "small.bin")}.items():
                status, _, body = fetch(port, "GET", path)
                if status != 200 or hashlib.sha256(body).hexdigest() != digest:
                    raise RuntimeError(f"{name} preflight failed for {path}")
            if name == "nginx":
                processes = subprocess.check_output(["ps", "-ww", "-eo", "pid=,ppid=,args="], text=True)
                workers = [int(fields[0]) for line in processes.splitlines()
                           if (fields := line.split(maxsplit=2))[1:] == [str(pid), "nginx: worker process"]]
                server_pids[name].extend(workers)
                meta["nginx_workers"] = len(workers)
                if not meta["nginx_workers"]:
                    raise RuntimeError("could not identify nginx workers")
        for active in (32, 128, 256):
            for name, url in urls.items():
                measure_gallery(url, active, assets)
                measure_small(url, active, 1)
            for i, order in enumerate(orders):
                for workload in ("gallery", "1KiB"):
                    for name in order:
                        url = urls[name]
                        server_before, client_before = process_cpu(server_pids[name]), client_cpu()
                        row = (measure_gallery(url, active, assets) if workload == "gallery"
                               else measure_small(url, active, seconds))
                        row.update(workload=workload, active=active, server=name, round=i,
                                   server_cpu_seconds=process_cpu(server_pids[name]) - server_before,
                                   client_cpu_seconds=client_cpu() - client_before)
                        rows.append(row)
            print(f"Finished {len(orders)} rounds at {active} connections", file=sys.stderr, flush=True)
    print(json.dumps({"metadata": meta, "assets": assets, "summary": summary(rows, names), "trials": rows}, indent=2))


if __name__ == "__main__":
    main()
