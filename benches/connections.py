"""Local driver for gallery.py --connections. Warm and measure explicit HTTP/1.1 sockets."""
import asyncio
from contextlib import AsyncExitStack
import json
from itertools import permutations
import math
import statistics
import sys
import time
from urllib.parse import urlsplit


async def request(sock, method, path, length):
    reader, writer = sock
    writer.write(f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode("ascii"))
    await writer.drain()
    status = await reader.readline()
    if not status.startswith(b"HTTP/1.1 200 "):
        raise ValueError(f"Unexpected response {status!r}")
    size = None
    while True:
        line = await reader.readline()
        if line == b"\r\n":
            break
        name, value = line.split(b":", 1)
        if name.lower() == b"content-length":
            size = int(value)
    if size != length:
        raise ValueError(f"Unexpected length {size!r} for {path}")
    if method == "GET":
        await reader.readexactly(size)


async def trial(url, active, idle, files, galleries_per_socket=6):
    parsed = urlsplit(url)
    assert parsed.hostname == "127.0.0.1"
    async with AsyncExitStack() as cleanup:
        async def connect():
            sock = await asyncio.open_connection(parsed.hostname, parsed.port)
            cleanup.callback(sock[1].close)
            await request(sock, "HEAD", "/", files["/"]["bytes"])
            return sock

        # Establish in small groups; the load phase starts only when all were served.
        sockets = []
        while len(sockets) < active + idle:
            count = min(16, active + idle - len(sockets))
            sockets.extend(await asyncio.gather(*(connect() for _ in range(count))))
        latencies = []

        async def download(sock):
            for _ in range(galleries_per_socket):
                start = time.perf_counter()
                for path, asset in files.items():
                    await request(sock, "GET", path, asset["bytes"])
                latencies.append(1000 * (time.perf_counter() - start))

        start = time.perf_counter()
        await asyncio.gather(*(download(sock) for sock in sockets[:active]))
        elapsed = time.perf_counter() - start
        await asyncio.gather(*(request(sock, "HEAD", "/", files["/"]["bytes"])
                               for sock in sockets[active:]))
        latencies.sort()
        return {"active": active, "idle": idle, "galleries": len(latencies),
                "seconds": elapsed, "per_second": len(latencies) / elapsed,
                "p50_ms": statistics.median(latencies),
                "p95_ms": latencies[math.ceil(len(latencies)*0.95)-1]}


async def main():
    config = json.load(sys.stdin)
    rows = []
    names = list(config["urls"])
    galleries_per_socket = 30 if config.get("long_bursts") else 6
    if "previous" in names:
        batches = [[(active, 0)] for active in config.get("compare_active", [256])]
        orders = list(permutations(names)) * 2
    else:
        batches = [[(32, 0), (128, 0), (256, 0), (128, 256)]]
        orders = [names, names[::-1]] * 2
    for batch_no, scenarios in enumerate(batches):
        if batch_no:
            # Release ephemeral client ports between loads. Keep consecutive
            # bursts at each concurrency level at the original cadence.
            await asyncio.sleep(35)
        if "previous" in names:
            for active, idle in scenarios:
                for name in names:
                    async with asyncio.timeout(15):
                        await trial(config["urls"][name], active, idle, config["files"])
        for round_no, order in enumerate(orders):
            for active, idle in scenarios:
                for name in order:
                    async with asyncio.timeout(15):
                        result = await trial(config["urls"][name], active, idle, config["files"],
                                             galleries_per_socket)
                    rows.append(dict(server=name, round=round_no, **result))
    print(json.dumps({"connections": rows}))


if __name__ == "__main__":
    asyncio.run(main())
