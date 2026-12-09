#!/usr/bin/env bash
# Build and install tess on Debian 13. Run from the repository root as a normal user with sudo.
set -euo pipefail

PAM_DIR="/usr/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)/security"

if [[ "${1:-}" == "--uninstall" ]]; then
  sudo pam-auth-update --package --remove tess || true
  sudo systemctl disable --now tessd.service || true
  sudo rm -f /usr/share/pam-configs/tess "${PAM_DIR}/pam_tess.so" /usr/bin/tessctl \
    /usr/libexec/tess/tessd /etc/systemd/system/tessd.service
  sudo systemctl daemon-reload
  echo "tess removed. Enrollment state in /var/lib/tess was kept; unenroll users first to restore their keyrings."
  exit 0
fi

cargo build --release --workspace
sudo install -D -m 0755 target/release/tessd /usr/libexec/tess/tessd
sudo install -D -m 0755 target/release/tessctl /usr/bin/tessctl
sudo install -D -m 0644 target/release/libpam_tess.so "${PAM_DIR}/pam_tess.so"
sudo install -D -m 0644 deploy/systemd/tessd.service /etc/systemd/system/tessd.service
sudo install -D -m 0644 deploy/pam/tess /usr/share/pam-configs/tess
sudo systemctl daemon-reload
sudo systemctl enable --now tessd.service
sudo systemctl restart tessd.service
sudo pam-auth-update --package --enable tess
echo "tess installed. Each user runs 'tessctl enroll' inside their desktop session."
