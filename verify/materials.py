"""Write a CycloneDX inventory of every Rust package in the locked workspace, including build and test inputs."""
import json
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
components = []
dependencies = []
for p in packages:
    ref = f"pkg:cargo/{p['name']}@{p['version']}"
    c = {"type": "library", "name": p["name"], "version": p["version"], "purl": ref, "bom-ref": ref}
    if "checksum" in p:
        c["hashes"] = [{"alg": "SHA-256", "content": p["checksum"]}]
    components.append(c)
    refs = []
    for d in p.get("dependencies", []):
        name, *version = d.split()
        matches = [x for x in packages if x["name"] == name and (not version or x["version"] == version[0])]
        if len(matches) != 1:
            raise SystemExit(f"Ambiguous lockfile dependency: {d}")
        refs.append(f"pkg:cargo/{name}@{matches[0]['version']}")
    dependencies.append({"ref": ref, "dependsOn": sorted(refs)})
if len({p["bom-ref"] for p in components}) != len(components):
    raise SystemExit("Package source ambiguity in Cargo.lock")
print(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components,
                  "dependencies": dependencies}, separators=(",", ":")))
