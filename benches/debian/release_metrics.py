"""Measure Debian release resource use and validated reverse proxy tail latency."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from itertools import permutations
import json
import os
from pathlib import Path
import platform
import socket
import statistics
import subprocess
import tempfile
import time

from measure import measure_small, sha256, source_revision


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def launch(stack, binary, prefix, config, port, nginx):
    (prefix / "logs").mkdir(parents=True)
    (prefix / "server.conf").write_text(config)
    args = [binary, "-p", str(prefix)+"/", "-c", "server.conf"]
    if nginx:
        args += ["-g", "daemon off;"]
    log = stack.enter_context(tempfile.TemporaryFile())
    started = time.monotonic_ns()
    proc = subprocess.Popen(args, stdout=log, stderr=log)
    def stop():
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
    stack.callback(stop)
    for _ in range(500):
        if proc.poll() is not None:
            log.seek(0)
            raise RuntimeError(log.read().decode())
        try:
            with closing(HTTPConnection("127.0.0.1",port,timeout=2)) as conn:
                fetch(conn)
            return proc.pid, (time.monotonic_ns()-started)/1e6
        except ConnectionRefusedError:
            time.sleep(.001)
    raise RuntimeError("no response from local listener")


def fetch(conn):
    conn.request("GET", "/small.bin")
    response = conn.getresponse()
    assert response.status == 200 and response.read() == b"x"*1024


def rss(pid):
    table = subprocess.check_output(["ps", "-eo", "pid=,ppid="], text=True)
    children = [child for child, parent in (row.split() for row in table.splitlines()) if parent == str(pid)]
    total = 0
    for process in [str(pid), *children]:
        fields = Path(f"/proc/{process}/status").read_text().splitlines()
        total += int(next(row.split()[1] for row in fields if row.startswith("VmRSS:")))
    return total


def trial(binary, name, base, html, origin, rounds, connections):
    with ExitStack() as stack:
        port = free_port()
        common = f"worker_processes 2; events {{}} http {{access_log off; server {{listen 127.0.0.1:{port}; root {html};"
        config = common + f"location /proxy/ {{ proxy_pass http://127.0.0.1:{origin}/; }} }} }}"
        pid, startup = launch(stack,binary,base,config,port,name=="nginx")
        time.sleep(.1)
        baseline = rss(pid)
        with ExitStack() as pool:
            clients = []
            for _ in range(connections):
                conn = pool.enter_context(closing(HTTPConnection("127.0.0.1",port,timeout=3)))
                fetch(conn)
                clients.append((conn,conn.sock))
            time.sleep(.1)
            loaded = rss(pid)
            for conn, original in clients:
                fetch(conn)
                assert conn.sock is original and original is not None
        return {"startup_ms":startup, "idle_rss_kib":baseline, "loaded_rss_kib":loaded,
                "incremental_kib_per_connection": (loaded-baseline)/connections,
                "proxy": measure_small(f"http://127.0.0.1:{port}/proxy", 32, rounds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx",type=Path,required=True)
    parser.add_argument("--barbican",type=Path,required=True)
    parser.add_argument("--control", type=Path, help="previous packaged executable for a same-host comparison")
    args = parser.parse_args()
    binaries = {"nginx":args.nginx, "barbican":args.barbican}
    if args.control:
        binaries["control"] = args.control
    names = tuple(binaries)
    orders = list(permutations(names)) if args.control else [names, names[::-1]] * 2
    os.environ["TOKIO_WORKER_THREADS"] = "2"
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        base=Path(tmp)
        html=base/"html"
        html.mkdir()
        (html/"small.bin").write_bytes(b"x"*1024)
        origin=free_port()
        config = f"worker_processes 2; events {{}} http {{access_log off; server {{listen 127.0.0.1:{origin}; root {html};}}}}"
        launch(stack,args.nginx,base/"origin",config,origin,True)
        rows = {name:[] for name in binaries}
        for run, order in enumerate(orders):
            for name in order:
                rows[name].append(trial(binaries[name],name,base/f"{name}-{run}",html,origin,2,256))
        summary = {k:{name:statistics.median(r[k] for r in results) for name,results in rows.items()}
                   for k in ("startup_ms","idle_rss_kib","incremental_kib_per_connection")}
        summary["proxy_p99_ms"] = {name:statistics.median(r["proxy"]["p99_ms"] for r in results) for name,results in rows.items()}
        print(json.dumps({"arch":platform.machine(),"revision":source_revision(),
                          "bytes":args.barbican.stat().st_size,"binary_sha256":sha256(args.barbican),
                          "binary_sha256_by_server":{name:sha256(exe) for name,exe in binaries.items()},
                          "orders":orders,
                          "workers":2,"idle_connections":256,"proxy_concurrency":32,
                          "summary":summary,"trials":rows},indent=2))


if __name__ == "__main__":
    main()
