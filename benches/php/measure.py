"""Measure the repository PHP page through two local frontends and one pool."""
import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import platform
import re
import resource
import subprocess
import sys
import tempfile
import time
from urllib.request import build_opener, ProxyHandler

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/compat"))
from php_fpm import port
from tls_http import running


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()


def children(pid):
    return [s for s in command("ps", "-axo", "ppid=,command=").splitlines()
            if s.strip().split(maxsplit=1)[0] == str(pid)]


def run(args, base, stack):
    example = ROOT / "examples/php-fpm"
    client = base / "client"
    subprocess.run(["go", "build", "-o", client, Path(__file__).with_name("client.go")], check=True)
    sock = base / "fpm.sock"
    pool_config = (example / "pool.conf").read_text().replace("127.0.0.1:19083", str(sock))
    php_workers = 32 if args.fastcgi_keepalive else 16
    pool_config = pool_config.replace("pm.max_children = 2", f"pm.max_children = {php_workers}")
    (base / "pool.conf").write_text(pool_config)
    log = stack.enter_context((base / "pool.log").open("w+"))
    pool = stack.enter_context(subprocess.Popen([args.php_fpm, "-F", "-y", base / "pool.conf"],
                                                stderr=log, stdout=log))
    stack.callback(pool.terminate)
    for _ in range(250):
        if pool.poll() is not None:
            raise RuntimeError((base / "pool.log").read_text())
        if sock.exists() and len(children(pool.pid)) == php_workers:
            break
        time.sleep(.025)
    else:
        raise TimeoutError("PHP-FPM pool startup")

    urls = {}
    workers = 0
    expected = None
    get = build_opener(ProxyHandler({})).open
    names = ("nginx", "barbican", "previous") if args.previous else ("nginx", "barbican")
    for name in names:
        prefix = base / name
        prefix.mkdir()
        (prefix / "logs").mkdir()
        listen = port()
        config = (example / "barbican.conf").read_text().replace("18083", str(listen))
        config = config.replace("error_log stderr;", f'error_log "{prefix}/error.log";')
        config = config.replace("root public;", f'root "{example}/public";')
        config = config.replace("127.0.0.1:19083", "unix:" + str(sock))
        if args.fastcgi_keepalive and name != "previous":
            # nginx has a cache per worker. Barbican shares its cache across the generation.
            idle = 1 if name == "nginx" else 16
            group = (f"upstream php {{ server unix:{sock}; keepalive {idle}; "
                     "keepalive_requests 1000; keepalive_timeout 100ms; }")
            config = config.replace("http {", "http { " + group)
            config = config.replace(f"fastcgi_pass unix:{sock};", "fastcgi_keep_conn on; fastcgi_pass php;")
        if name == "nginx":
            config = "worker_processes 16;\n" + config
        (prefix / "site.conf").write_text(config)
        cmd = [getattr(args, name).resolve(), "-p", str(prefix) + "/", "-c", "site.conf"]
        stack.enter_context(running(cmd + (["-g", "daemon off;"] if name == "nginx" else []), listen))
        if name == "nginx":
            pid = int((prefix / "barbican.pid").read_text())
            workers = sum("nginx: worker process" in s for s in children(pid))
            if workers != 16:
                raise RuntimeError(f"expected 16 nginx workers, got {workers}")
        urls[name] = f"http://127.0.0.1:{listen}/?name=Victor"
        with get(urls[name], timeout=5) as response:
            body = response.read()
        result = json.loads(body)
        if result != {"runtime": "fpm-fcgi", "php": result["php"], "method": "GET",
                      "hello": "Victor", "body_bytes": 0} or expected not in (None, body):
            raise ValueError(f"{name} failed PHP preflight: {result}")
        expected = body

    body_file = base / "expected.json"
    body_file.write_bytes(expected)
    rows = []
    for concurrency in args.connections:
        def trial(name, count):
            if args.fastcgi_keepalive:
                time.sleep(.25)  # Release the other frontend's idle PHP children.
            result = subprocess.run([client, urls[name], str(concurrency), str(count), body_file],
                                    text=True, stdout=subprocess.PIPE, check=True)
            return json.loads(result.stdout)
        for name in urls:
            trial(name, 2048)
        orders = list(permutations(names)) if args.previous else [names, names[::-1]] * 3
        for rep, order in enumerate(orders):
            for name in order:
                row = trial(name, 32768)
                rows.append(dict(server=name, concurrency=concurrency, round=rep+1, **row))
            print(f"{concurrency} connections, round {rep+1}/6 complete", file=sys.stderr, flush=True)
    socket_errors = Counter()
    with (base / "nginx/error.log").open() as errors:
        for line in errors:
            match = re.search(r"failed \(([^)]+)\) while connecting to upstream", line)
            if match:
                socket_errors[match[1]] += 1
    return dict(nginx_upstream_connect_errors=dict(socket_errors),
                somaxconn=int(command("sysctl", "-n", "kern.ipc.somaxconn")), revision=command("git", "-C", ROOT, "rev-parse", "HEAD"),
                machine=platform.machine(), os=platform.platform(), cpu=command("sysctl", "-n", "machdep.cpu.brand_string"),
                nginx=command(args.nginx, "-v"), nginx_workers=workers, php=result["php"], php_workers=php_workers,
                fastcgi_keepalive=args.fastcgi_keepalive,
                client=command("go", "version"), backend="Unix socket", frontend="HTTP/1.1 keep-alive",
                path="/?name=Victor", body_sha256=sha256(expected).hexdigest(),
                barbican_sha256=sha256(args.barbican.read_bytes()).hexdigest(),
                previous_sha256=sha256(args.previous.read_bytes()).hexdigest() if args.previous else None,
                trials=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fastcgi-keepalive", action="store_true",
                        help="compare cached local upstreams, leaving the optional previous binary on fresh sockets")
    parser.add_argument("--connections", type=int, nargs="+", choices=(1, 8, 32, 128, 256), default=(32, 128, 256))
    parser.add_argument("--previous", type=Path, help="compare a previous release in all six server orders")
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path, default=ROOT / "target/release/barbican")
    parser.add_argument("--php-fpm", type=Path, required=True)
    args = parser.parse_args()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 2048:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(2048, hard) if hard >= 0 else 2048, hard))
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-php-bench-") as tmp, ExitStack() as stack:
        print(json.dumps(run(args, Path(tmp).resolve(), stack), indent=2))
