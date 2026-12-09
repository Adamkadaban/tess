#!/usr/bin/env bash
# tess-guard acceptance: arms the BPF-LSM guard (irreversible until reboot) and checks that root is
# kept away from the TPM and tessd while PIN sign-in keeps working. Run on the test VM only.
set -uo pipefail
source "$(dirname "$0")/lib.sh"

root_fails() { ! sudo "$@" >/dev/null 2>&1; }

setup
t_enroll

say "control: before arming, root can do all of this"
TESSD_PID="$(systemctl show -p MainPID --value tessd)"
check "control: root can use the TPM" sudo tpm2_getrandom 8 --hex
check "control: root can open tessd memory" sudo python3 -c "open('/proc/$TESSD_PID/mem','rb')"
check "control: root can use bpf()" sudo bpftool prog list -q
echo

say "arm guard"
check "guard arms" sudo /usr/libexec/tess/tess-guard arm
check "status reports armed" bash -c "sudo /usr/libexec/tess/tess-guard status | grep -q ARMED"
TESSD_PID="$(systemctl show -p MainPID --value tessd)"

say "root is denied"
check "root cannot use the TPM directly" root_fails tpm2_getrandom 8
check "root cannot open /dev/tpmrm0" root_fails python3 -c 'open("/dev/tpmrm0","rb")'
check "root cannot read tessd memory" root_fails python3 -c "open('/proc/$TESSD_PID/mem','rb')"
check "root cannot read tessd environ" root_fails cat "/proc/$TESSD_PID/environ"
check "root cannot ptrace-read PID 1 memory" root_fails python3 -c "open('/proc/1/mem','rb')"
check "root cannot SIGKILL tessd" root_fails kill -9 "$TESSD_PID"
check "tessd still alive" sudo kill -0 "$TESSD_PID"
check "root cannot use bpf()" root_fails bpftool prog list
check "root cannot unpin guard links" root_fails rm -f /sys/fs/bpf/tess-guard/bpf
check "root cannot unmount bpffs" root_fails umount /sys/fs/bpf
check "root cannot overwrite tessd binary" root_fails sh -c 'echo x >> /usr/libexec/tess/tessd'
check "root cannot replace tessd binary" root_fails mv /usr/libexec/tess/tessd /usr/libexec/tess/tessd.bak
check "root cannot delete tessd binary" root_fails rm /usr/libexec/tess/tessd

say "sign-in still works under the guard"
start_keyring_locked
check "PIN login unlocks keyring with guard armed" pam_login "$PIN"
check "keyring unlocked" keyring_unlocked
check "items readable" items_readable
check "systemd can still restart tessd" sudo systemctl restart tessd
sleep 1
start_keyring_locked
check "restarted tessd still reaches the TPM" pam_login "$PIN"
check "keyring unlocked after restart" keyring_unlocked

stop_keyring
printf '\n%d passed, %d failed (guard stays armed until reboot)\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
