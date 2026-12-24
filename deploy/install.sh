#!/usr/bin/env bash
# Build tess from source and install it as Debian packages. Run as a normal user with sudo.
#   deploy/install.sh               build and install
#   deploy/install.sh --hardened    also arm the BPF-LSM guard at every boot (needs the bpf LSM active)
#   deploy/install.sh --uninstall
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--uninstall" ]]; then
  sudo apt-get remove tess
  sudo apt-get remove tess-face-models
  sudo rm -f /etc/systemd/coredump.conf.d/tess.conf
  exit 0
fi

./tools/build-deb.sh
sudo apt-get install --reinstall --allow-downgrades -y ./dist/*.deb
# Before there was a package, this script put its units here, where they win over the packaged ones.
if [[ -e /etc/systemd/system/tessd.service ]]; then
  sudo rm -f /etc/systemd/system/tessd.service /etc/systemd/system/tess-guard.service
  sudo systemctl daemon-reload
  sudo systemctl restart tessd.service
fi

if [[ "${1:-}" == "--hardened" ]]; then
  grep -qw bpf /sys/kernel/security/lsm || { echo "error: the bpf LSM is not active (add bpf to lsm=)" >&2; exit 1; }
  grep -q '\[confidentiality\]' /sys/kernel/security/lockdown || {
    echo "error: add lockdown=confidentiality to the kernel command line first" >&2; exit 1; }
  sudo install -D -m 0644 /dev/stdin /etc/systemd/coredump.conf.d/tess.conf <<'CONF'
# tess hardened profile: a core dump of gnome-keyring-daemon would contain the keyring secret.
[Coredump]
Storage=none
CONF
  sudo systemctl enable tess-guard.service
  echo "tess-guard enabled; it arms at next boot (or now: sudo systemctl start tess-guard)."
fi
echo "Installed. Sign out and back in once, then open Tess to set up your PIN and face."
