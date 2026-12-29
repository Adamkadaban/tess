"""Verify signed public evidence for both supported architectures before publishing a draft."""
import argparse
import hashlib
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "verify"))
from receipt import require, verify


def check(assets, tag, commit, keyring):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "not a version tag")
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "not a commit")
    members = {"SHA256SUMS", "SHA256SUMS.asc", "release.txt", "checksums", "tools.log", "configurations.log",
               "fixtures.log", "materials.cdx.json", "advisories.json"}
    names = set()
    for arch in ("amd64", "arm64"):
        pkg = assets / f"tess_{tag[1:]}_{arch}.deb"
        bundle = pkg.with_suffix(".evidence.tar.gz")
        names.update((pkg.name, bundle.name))
        require(bundle.is_file() and not bundle.is_symlink(), f"missing evidence for {arch}")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            found = set()
            with tarfile.open(bundle, "r|gz") as tar:
                for entry in tar:
                    limit = 2 * 1024 * 1024 if entry.name == "materials.cdx.json" else 65536
                    require(entry.name in members - found and entry.isfile() and 0 < entry.size <= limit,
                            "invalid evidence bundle")
                    (directory / entry.name).write_bytes(tar.extractfile(entry).read())
                    found.add(entry.name)
            require(found == members, "incomplete evidence bundle")
            subprocess.run(["gpgv", "--keyring", str(keyring.resolve()), "SHA256SUMS.asc", "SHA256SUMS"],
                           cwd=directory, check=True)
            verify(directory, pkg, commit)
    require({p.name for p in assets.iterdir()} == names, "unexpected release assets")
    for name in sorted(names):
        with (assets / name).open("rb") as f:
            print(f"{hashlib.file_digest(f, 'sha256').hexdigest()}  {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path)
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("keyring", type=Path)
    args = parser.parse_args()
    try:
        check(args.assets, args.tag, args.commit, args.keyring)
    except (ValueError, OSError, tarfile.TarError, subprocess.CalledProcessError) as e:
        parser.exit(1, f"Refusing release: {e}\n")
