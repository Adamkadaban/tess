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
echo "Installed. Sign out and back in once, then open Tess to set up your PIN and face."
