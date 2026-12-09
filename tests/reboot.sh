#!/usr/bin/env bash
# Post-reboot acceptance: enrollment survives a reboot, the guard re-arms at boot, kernel lockdown
# is in confidentiality mode, and a PIN sign-in still unlocks the keyring. Run on the test VM after
# guard.sh (or e2e.sh with the final unenroll skipped) and a reboot.
set -uo pipefail
source "$(dirname "$0")/lib.sh"

say "post-reboot state"
check "lockdown is confidentiality" grep -q '\[confidentiality\]' /sys/kernel/security/lockdown
check "bpf LSM active" grep -qw bpf /sys/kernel/security/lsm
check "guard armed at boot" bash -c "sudo /usr/libexec/tess/tess-guard status | grep -q ARMED"
check "tessd running" systemctl is-active --quiet tessd
check "root still cannot use the TPM" bash -c "! sudo tpm2_getrandom 8 >/dev/null 2>&1"
check "enrollment survived reboot" status_has '"enrolled": true'
check "boot state matches enrollment" status_has '"boot_state_ok": true'

say "sign-in after reboot"
sudo rm -rf "$RUN"
sudo install -d -o "$U" -m 0700 "$RUN"
as_user dbus-daemon --session --fork --address="unix:path=$RUN/bus" >/dev/null
start_keyring_locked
check "keyring locked at fresh session" keyring_locked
check "PIN login after reboot" pam_login "$PIN"
check "keyring unlocked after reboot" keyring_unlocked
check "items readable after reboot" items_readable
GKR_PID="$(pgrep -u "$U" -x gnome-keyring-d | head -1)"
check "root cannot read gnome-keyring-daemon memory after reboot" bash -c "! sudo python3 -c \"open('/proc/$GKR_PID/mem','rb')\" 2>/dev/null"
check "root cannot write under /usr after reboot" bash -c "! sudo touch /usr/local/bin/tess-guard-probe 2>/dev/null"
stop_keyring
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
