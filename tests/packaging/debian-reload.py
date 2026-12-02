"""Exercise the installed, running Debian service in the disposable package check."""
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))
from reload import downloads_across_reload, wait_for_root
from shutdown import BODY


def main():
    conf = Path("/etc/barbican/barbican.conf")
    pidfile = Path("/run/barbican/barbican.pid")
    docroot = Path("/usr/share/barbican/html")
    original, pid = conf.read_bytes(), pidfile.read_bytes()
    port = 18081
    listen = f"listen 127.0.0.1:{port}".encode()
    root = f"root {docroot};".encode()
    assert original.count(listen + b";") == original.count(root) == 1
    sample = original.replace(listen + b";", listen + b" sndbuf=32k;")

    def reload_config(content):
        conf.write_bytes(content)
        subprocess.run(["runuser", "-u", "barbican", "--", "/usr/sbin/barbican",
                        "-p", "/etc/barbican", "-c", str(conf), "-s", "reload"],
                       check=True, timeout=5)

    with tempfile.TemporaryDirectory(dir=docroot) as tmp:
        base = Path(tmp)
        base.chmod(0o755)
        for generation in ("old", "new"):
            directory = base / generation
            directory.mkdir()
            (directory / "index.html").write_bytes(generation.encode())

        (base / "old/download").write_bytes(BODY)

        def activate(generation):
            directory = base / generation
            reload_config(sample.replace(root, f'root "{directory}";'.encode()))

        try:
            activate("old")
            wait_for_root(port, b"old", "barbican")
            downloads_across_reload(port, lambda: activate("new"), "barbican")
            assert pidfile.read_bytes() == pid, "reload replaced the running daemon"
        finally:
            reload_config(original)
            wait_for_root(port, (docroot / "index.html").read_bytes(), "barbican")
    print("Installed package completed all eight 1 MiB downloads across reload on their original sockets.")


if __name__ == "__main__":
    main()
