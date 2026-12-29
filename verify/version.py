"""Fail before packaging if any shipped version or release note belongs to another release."""
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

root = Path(__file__).resolve().parents[1]
version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
debian = re.match(r"tess \(([^)]+)\)", (root / "debian/changelog").read_text())
notes = re.search(r"^## ([^ ]+) ", (root / "CHANGELOG.md").read_text(), re.MULTILINE)
app = ET.parse(root / "ui/io.github.adamkadaban.Tess.metainfo.xml").find("./releases/release")
if not (debian and notes and app is not None and debian[1] == notes[1] == app.get("version") == version):
    raise SystemExit("Cargo, Debian, Changelog and AppStream must describe the same release")
print(version)
