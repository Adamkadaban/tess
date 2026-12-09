#!/usr/bin/env bash
# Build and install tess on Debian 13. Run from the repository root as a normal user with sudo.
set -euo pipefail
# --hardened additionally enables the BPF-LSM guard at boot (needs the bpf LSM active).

PAM_DIR="/usr/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)/security"

if [[ "${1:-}" == "--uninstall" ]]; then
  sudo pam-auth-update --package --remove tess || true
  sudo systemctl disable --now tessd.service || true
  sudo systemctl disable tess-guard.service || true
  sudo rm -f /usr/share/pam-configs/tess "${PAM_DIR}/pam_tess.so" /usr/bin/tessctl \
    /usr/libexec/tess/tessd /usr/libexec/tess/tess-guard \
    /etc/systemd/system/tessd.service /etc/systemd/system/tess-guard.service
  sudo systemctl daemon-reload
  echo "tess removed. Enrollment state in /var/lib/tess was kept; unenroll users first to restore their keyrings."
  exit 0
fi

cargo build --release --workspace
sudo install -D -m 0755 target/release/tessd /usr/libexec/tess/tessd
sudo install -D -m 0755 target/release/tessctl /usr/bin/tessctl
sudo install -D -m 0755 target/release/tess-guard /usr/libexec/tess/tess-guard
sudo install -D -m 0644 deploy/systemd/tess-guard.service /etc/systemd/system/tess-guard.service
sudo install -D -m 0644 target/release/libpam_tess.so "${PAM_DIR}/pam_tess.so"
sudo install -D -m 0644 deploy/systemd/tessd.service /etc/systemd/system/tessd.service
sudo install -D -m 0644 deploy/pam/tess /usr/share/pam-configs/tess
sudo systemctl daemon-reload
sudo systemctl enable --now tessd.service
sudo systemctl restart tessd.service
sudo pam-auth-update --package --enable tess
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
echo "tess installed. Each user runs 'tessctl enroll' inside their desktop session."
