"""Compare installed regular files and symlinks, including /etc, to the candidate .deb's payload."""
import filecmp
import stat
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve(strict=True)
for file in sorted(root.rglob("*")):
    installed = Path("/") / file.relative_to(root)
    if file.is_symlink():
        same = installed.is_symlink() and file.readlink() == installed.readlink()
    elif file.is_dir():
        continue
    else:
        same = (installed.is_file() and not installed.is_symlink()
                and stat.S_IMODE(file.stat().st_mode) == stat.S_IMODE(installed.stat().st_mode)
                and filecmp.cmp(file, installed, shallow=False))
    if not same:
        raise SystemExit(f"Installed file differs from candidate: {installed}")
print("Installed package files and configuration match the candidate.")
