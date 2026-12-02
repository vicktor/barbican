"""Add the packaged executable hash and the separately built native PCRE2 library."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

source, package, output = map(Path, sys.argv[1:])
bom = json.loads(source.read_text())
assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
with tempfile.TemporaryDirectory() as root:
    subprocess.run(["dpkg-deb", "-x", package, root], check=True)
    executable = Path(root) / "usr/sbin/barbican"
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
