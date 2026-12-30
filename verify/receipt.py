"""Check a Tess build receipt against the package, not just a release filename."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

CHECKS = [
    "format", "lint", "tests", "wire", "receipts", "abi", "lean", "kernel", "tla", "refinement",
    "kani", "desktop", "package", "upgrade-06", "upgrade-07", "upgrade-08", "session-07", "session-08",
    "install", "acceptance", "face", "camera", "lockscreen", "app", "prepare-reboot", "tools", "reboot", "lifecycle", "fixtures",
    "configurations", "payload", "materials", "advisories",
]
PUBLIC_LOGS = {"tools.log", "configurations.log", "fixtures.log"}
PUBLIC_JSON = {"materials.log": "materials.cdx.json", "advisories.log": "advisories.json"}
CONFIG_PHASES = {"upgrade-06", "upgrade-07", "upgrade-08", "session-07", "session-08", "install", "acceptance", "face",
                 "camera", "lockscreen", "app", "prepare-reboot", "reboot", "lifecycle"}
HEX = r"[0-9a-f]{64}"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(directory, package, commit, *, private=False):
    def contents(name):
        path = directory / name
        require(path.is_file() and not path.is_symlink(), f"missing or linked file: {name}")
        return path.read_bytes()

    record = contents("release.txt").decode()
    meta = re.fullmatch(r"source_commit=([0-9a-f]{40})\nversion=([0-9]+\.[0-9]+\.[0-9]+)\narchitecture=(amd64|arm64)\n", record)
    require(meta and meta[1] == commit, "wrong source, version or architecture")
    name = f"tess_{meta[2]}_{meta[3]}.deb"
    require(package.name == name and package.is_file() and not package.is_symlink(), "wrong package")
    with package.open("rb") as inp:
        package_hash = hashlib.file_digest(inp, "sha256").hexdigest()

    def manifest(filename, expected, logs=False):
        found = set()
        for line in contents(filename).decode().splitlines():
            m = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9_.+-]+)", line)
            require(m and m[2] in expected and m[2] not in found, f"unexpected entry in {filename}")
            item = m[2]
            if item == name:
                digest = package_hash
            elif logs and item.endswith(".log"):
                digest = hashlib.sha256(contents("private/" + item)).hexdigest() if private else None
            else:
                digest = hashlib.sha256(contents(item)).hexdigest()
            require(digest is None or digest == m[1], f"wrong digest: {item}")
            if item in PUBLIC_LOGS:
                require(hashlib.sha256(contents(item)).hexdigest() == m[1], f"wrong public record: {item}")
            if item in PUBLIC_JSON:
                require(hashlib.sha256(contents(PUBLIC_JSON[item])).hexdigest() == m[1], f"wrong public record: {item}")
            found.add(item)
        require(found == expected, f"incomplete {filename}")

    manifest("checksums", {name, *(f"{check}.log" for check in CHECKS)}, logs=True)
    manifest("SHA256SUMS", {name, "release.txt", "checksums", *PUBLIC_LOGS, *PUBLIC_JSON.values()})
    materials = json.loads(contents("materials.cdx.json"))
    audit = json.loads(contents("advisories.json"))
    require(materials.get("bomFormat") == "CycloneDX" and materials.get("components"), "missing materials")
    require(audit.get("vulnerabilities", {}).get("count") == 0 and audit.get("database", {}).get("last-commit"),
            "missing or unsuccessful RustSec check")
    require(audit.get("lockfile", {}).get("dependency-count") == len(materials["components"]), "different audited lockfile")
    defaults = re.findall(rf"^({HEX})  deploy/face\.toml\.example$", contents("tools.log").decode(), re.MULTILINE)
    require(len(defaults) == 1, "missing packaged default configuration digest")
    phases = set()
    for line in contents("configurations.log").decode().splitlines():
        m = re.fullmatch(rf"([a-z0-9-]+) ({HEX}) ({HEX}) ({HEX}(?:,{HEX})*)", line)
        require(m and m[1] in CONFIG_PHASES - phases and m[2] == m[3] and m[2] in m[4].split(","),
                "invalid or mismatched loaded configuration")
        if m[1] in {"install", "prepare-reboot", "reboot", "lifecycle"}:
            require(m[2] == defaults[0], f"{m[1]} did not use the packaged defaults")
        phases.add(m[1])
    require(phases == CONFIG_PHASES, "missing per-phase configuration evidence")
    groups = set()
    for line in contents("fixtures.log").decode().splitlines():
        m = re.fullmatch(rf"(sessions|scenes|models): [1-9][0-9]* files, sha256={HEX}", line)
        require(m and m[1] not in groups, "invalid fixture identity")
        groups.add(m[1])
    require(groups == {"sessions", "scenes", "models"}, "incomplete fixture identities")
    for field, want in [("Package", "tess"), ("Version", meta[2]), ("Architecture", meta[3])]:
        actual = subprocess.check_output(["dpkg-deb", "-f", str(package), field], text=True).strip()
        require(actual == want, f"wrong package {field}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("package", type=Path)
    parser.add_argument("commit")
    parser.add_argument("--private", action="store_true")
    args = parser.parse_args()
    try:
        verify(args.directory, args.package, args.commit, private=args.private)
    except (ValueError, OSError, subprocess.CalledProcessError) as e:
        parser.exit(1, f"Invalid release evidence: {e}\n")
