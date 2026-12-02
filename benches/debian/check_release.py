"""Evaluate the phase 8 thresholds from the native Debian benchmark artifacts."""
import json
from pathlib import Path
import sys


def main(static_path, metrics_path):
    comparison = json.loads(static_path.read_text())
    static = comparison["summary"]
    resources = json.loads(metrics_path.read_text())
    meta = comparison["metadata"]
    if (meta["smoke"] or not meta["revision"] or meta["revision"] != resources["revision"]
            or meta["machine"] != resources["arch"]
            or meta["binary_sha256"]["barbican"] != resources["binary_sha256"]):
        raise SystemExit("release thresholds require full trials of the same revision, architecture and executable")
    medians = resources["summary"]
    failures = []

    def report(metric, passed, result):
        print(f"{metric}: {result} ({'pass' if passed else 'fail'})")
        if not passed:
            failures.append(metric)

    for connections in (32, 128, 256):
        for workload in ("gallery", "1KiB"):
            row, = (r for r in static if r["workload"] == workload and r["active"] == connections)
            ratio = row["ratio"]
            if workload == "1KiB":
                report(f"{workload} at {connections} connections", ratio >= 0.90, f"{ratio:.1%} of nginx")
            else:
                print(f"{workload} at {connections} connections: {ratio:.1%} of nginx")

    report("Executable size", 0 < resources["bytes"] < 10_000_000, f"{resources['bytes']} B")
    rss = medians["idle_rss_kib"]["barbican"] * 1024
    report("Idle RSS", 0 < rss < 15_000_000, f"{rss:,.0f} B")
    startup = medians["startup_ms"]["barbican"]
    report("Startup", 0 < startup < 50, f"{startup:.2f} ms")
    for key, maximum, unit in (("incremental_kib_per_connection", 1.20, "KiB"),
                               ("proxy_p99_ms", 1.10, "ms")):
        value, reference = (medians[key][server] for server in ("barbican", "nginx"))
        report(key, reference > 0 and 0 < value <= reference * maximum,
               f"{value:.2f} {unit}, nginx {reference:.2f} {unit}")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main(*(Path(arg) for arg in sys.argv[1:])))
