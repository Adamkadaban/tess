#!/usr/bin/env bash
# Build tess from source and install the Debian package. Run as a normal user with sudo.
#   deploy/install.sh               build and install
#   deploy/install.sh --uninstall
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--uninstall" ]]; then
  sudo apt-get remove tess
  exit 0
fi

./tools/build-deb.sh
sudo apt-get install --reinstall --allow-downgrades -y ./dist/*.deb
# Before there was a package, this script put its units here, where they win over the packaged ones.
if [[ -e /etc/systemd/system/tessd.service ]]; then
  sudo rm -f /etc/systemd/system/tessd.service
  sudo systemctl daemon-reload
  sudo systemctl restart tessd.service
fi

echo "Installed. Sign out and back in once, then open Tess to set up your PIN and face."
