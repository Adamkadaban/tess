"""Identify the test inputs without including their paths or picture contents in public receipts."""
import hashlib
import sys
from pathlib import Path

for label, directory in zip(("sessions", "scenes", "models"), sys.argv[1:], strict=True):
    root = Path(directory).resolve(strict=True)
    digest = hashlib.sha256()
    count = 0
    for path in sorted(root.rglob("*")):
        if path.is_symlink() and (not path.resolve(strict=True).is_relative_to(root) or path.is_dir()):
            raise SystemExit(f"{label}: use a self-contained fixture directory")
        if path.is_dir():
            continue
        if not path.is_file():
            raise SystemExit(f"{label}: fixture is not a regular file")
        digest.update(bytes(path.relative_to(root)) + b"\0")
        with path.open("rb") as inp:
            digest.update(hashlib.file_digest(inp, "sha256").digest())
        count += 1
    if not count:
        raise SystemExit(f"{label}: empty fixture directory")
    print(f"{label}: {count} files, sha256={digest.hexdigest()}")
