"""The signing and verification boundary, with a disposable key and empty test packages."""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "verify"))
from receipt import CHECKS, CONFIG_PHASES, PUBLIC_JSON, PUBLIC_LOGS, verify


def write_sums(directory, output, files):
    (directory / output).write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in files
    ))


def refresh(build, logs, pkg):
    write_sums(build, "checksums", [pkg, *sorted(logs.iterdir())])
    public = ("release.txt", *sorted(PUBLIC_LOGS), *PUBLIC_JSON.values(), "checksums")
    write_sums(build, "SHA256SUMS", [pkg, *(build / n for n in public)])


class ReleaseEvidence(unittest.TestCase):
    def test_only_complete_signed_assets_for_the_expected_commit_pass(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            home = root / "gnupg"
            home.mkdir(mode=0o700)
            env = os.environ | {"GNUPGHOME": str(home)}

            def run(*args, check=True):
                return subprocess.run(args, env=env, check=check, capture_output=True)

            run("gpg", "--batch", "--passphrase", "", "--quick-generate-key", "Tess receipt test", "ed25519", "sign", "1d")
            listing = run("gpg", "--batch", "--with-colons", "--list-keys").stdout.decode().splitlines()
            fingerprint = next(line.split(":")[9] for line in listing if line.startswith("fpr:"))
            keyring = root / "trusted.gpg"
            keyring.write_bytes(run("gpg", "--export", fingerprint).stdout)
            assets = root / "assets"
            assets.mkdir()
            commit = "1" * 40
            for arch in ("amd64", "arm64"):
                build = root / arch
                logs = build / "private"
                logs.mkdir(parents=True)
                control = build / "empty" / "DEBIAN"
                control.mkdir(parents=True)
                (control / "control").write_text(f"Package: tess\nVersion: 0.0.0\nArchitecture: {arch}\n"
                                                  "Maintainer: Fixture <test@example.invalid>\nDescription: test only\n")
                pkg = build / f"tess_0.0.0_{arch}.deb"
                run("dpkg-deb", "--root-owner-group", "--build", control.parent, pkg)
                for name in CHECKS:
                    (logs / f"{name}.log").write_text("test fixture\n")
                cfg = hashlib.sha256(b"example").hexdigest()
                (logs / "tools.log").write_text(f"{cfg}  deploy/face.toml.example\n")
                (logs / "configurations.log").write_text("".join(f"{phase} {cfg} {cfg} {cfg}\n" for phase in sorted(CONFIG_PHASES)))
                (logs / "fixtures.log").write_text("".join(f"{n}: 1 files, sha256={cfg}\n" for n in ("sessions", "scenes", "models")))
                for name in PUBLIC_LOGS:
                    shutil.copyfile(logs / name, build / name)
                (logs / "materials.log").write_text('{"bomFormat":"CycloneDX","components":[{"type":"library","name":"fixture"}]}')
                (logs / "advisories.log").write_text('{"vulnerabilities":{"count":0},"database":{"last-commit":"fixture"},"lockfile":{"dependency-count":1}}')
                for name, public in PUBLIC_JSON.items():
                    shutil.copyfile(logs / name, build / public)
                (build / "release.txt").write_text(f"source_commit={commit}\nversion=0.0.0\narchitecture={arch}\n")
                if arch == "amd64":
                    original = (build / "configurations.log").read_text()
                    incomplete = "".join(s for s in original.splitlines(keepends=True) if not s.startswith("reboot "))
                    for path in (build, logs):
                        (path / "configurations.log").write_text(incomplete)
                    refresh(build, logs, pkg)
                    with self.assertRaisesRegex(ValueError, "missing per-phase configuration"):
                        verify(build, pkg, commit, private=True)
                    for path in (build, logs):
                        (path / "configurations.log").write_text(original)
                refresh(build, logs, pkg)
                run(ROOT / "tools/sign-release.sh", build, commit, fingerprint)
                shutil.copyfile(pkg, assets / pkg.name)
                bundle = pkg.with_suffix(".evidence.tar.gz")
                shutil.copyfile(bundle, assets / bundle.name)
            verify_cmd = [sys.executable, ROOT / "tools/check-release.py", assets, "v0.0.0"]
            self.assertEqual(run(*verify_cmd, commit, keyring).returncode, 0)
            self.assertNotEqual(run(*verify_cmd, "2" * 40, keyring, check=False).returncode, 0)
            other = root / "untrusted.gpg"
            other.touch()
            self.assertNotEqual(run(*verify_cmd, commit, other, check=False).returncode, 0)
            (assets / pkg.name).write_bytes(b"not the tested package")
            self.assertNotEqual(run(*verify_cmd, commit, keyring, check=False).returncode, 0)
