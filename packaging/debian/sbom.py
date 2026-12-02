"""Verify the packaged executable and inventory its native libraries."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

source, package, output, unwinder = map(Path, sys.argv[1:])
bom = json.loads(source.read_text())
assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
with tempfile.TemporaryDirectory() as root:
    subprocess.run(["dpkg-deb", "-x", package, root], check=True)
    executable = Path(root) / "usr/sbin/barbican"
    size = executable.stat().st_size
    print(f"Packaged executable: {size:,} bytes")
    if size >= 10_000_000:
        raise SystemExit("packaged executable must be smaller than 10,000,000 bytes")
    dynamic = subprocess.check_output(["readelf", "-d", executable], text=True)
    needed = set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic))
    glibc = {"libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1",
             "ld-linux-aarch64.so.1", "ld-linux-x86-64.so.2"}
    if "libc.so.6" not in needed or needed - glibc:
        raise SystemExit(f"unexpected ELF dependencies in packaged binary: {sorted(needed)}")
    sha = hashlib.sha256(executable.read_bytes()).hexdigest()
bom["metadata"]["component"]["hashes"] = [{"alg": "SHA-256", "content": sha}]
version = subprocess.check_output(["pkg-config", "--modversion", "libpcre2-8"], text=True).strip()
native = f"pkg:github/PCRE2Project/pcre2@pcre2-{version}"
bom["components"].append({"type": "library", "name": "PCRE2", "version": version,
                          "bom-ref": native, "purl": native, "licenses": [{"license": {"id": "BSD-3-Clause"}}]})
wrapper, = (c["bom-ref"] for c in bom["components"] if c["name"] == "pcre2-sys")
edge, = (d for d in bom["dependencies"] if d["ref"] == wrapper)
edge.setdefault("dependsOn", []).append(native)
bom["dependencies"].append({"ref": native, "dependsOn": []})
gcc_version = subprocess.check_output(["cc", "-dumpfullversion"], text=True).strip()
gcc_ref = f"libgcc_eh.a@{gcc_version}"
bom["components"].append({"type": "library", "name": "libgcc_eh.a", "version": gcc_version,
                          "bom-ref": gcc_ref, "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(unwinder.read_bytes()).hexdigest()}]})
executable_ref = bom["metadata"]["component"]["bom-ref"]
edge, = (d for d in bom["dependencies"] if d["ref"] == executable_ref)
edge.setdefault("dependsOn", []).append(gcc_ref)
bom["dependencies"].append({"ref": gcc_ref, "dependsOn": []})
# The Rust generator emits absolute workspace paths as refs. Use the same
# stable package identifiers for component declarations and dependency edges.
root = Path.cwd().as_uri() + "/"
def portable(value):
    if isinstance(value, str) and value.startswith("path+" + root):
        return "workspace:" + value[len("path+"+root):]
    return value
for item in [bom["metadata"]["component"], *bom["components"]]:
    item["bom-ref"] = portable(item["bom-ref"])
for edge in bom["dependencies"]:
    edge["ref"] = portable(edge["ref"])
    edge["dependsOn"] = sorted(portable(r) for r in edge.get("dependsOn", []))
bom["components"].sort(key=lambda c: c["bom-ref"])
bom["dependencies"].sort(key=lambda edge: edge["ref"])
output.write_text(json.dumps(bom, sort_keys=True, indent=2)+"\n")
