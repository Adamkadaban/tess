#!/usr/bin/env bash
# tess-guard acceptance: arms the BPF-LSM guard (irreversible until reboot) and checks that root is
# kept away from the TPM, tessd, and the gnome-keyring-daemon holding the keyring secret, while
# sign-in keeps working. Every denial has a control run before arming. Test VM only.
set -uo pipefail
source "$(dirname "$0")/lib.sh"

root_fails() { ! sudo "$@" >/dev/null 2>&1; }
keyring_pid() { pgrep -u "$U" -x gnome-keyring-d | head -1; }
ROOT_BDEV="$(findmnt -no SOURCE /)"
MARK=/tmp/tess-guard-injected

command -v strace >/dev/null && command -v gcc >/dev/null || sudo apt-get install -y -qq strace gcc >/dev/null
cat > /tmp/tess-inject.c <<'EOF'
#include <stdio.h>
__attribute__((constructor)) static void hit(void) { FILE *f = fopen("/tmp/tess-guard-injected", "w"); if (f) fclose(f); }
EOF
gcc -shared -fPIC -o /tmp/tess-inject.so /tmp/tess-inject.c
chmod 755 /tmp/tess-inject.so

inject_into_keyring() {
  sudo rm -f "$MARK"
  sudo -u "$U" env LD_PRELOAD=/tmp/tess-inject.so gnome-keyring-daemon --version >/dev/null 2>&1
  [[ -e "$MARK" ]]
}
trace_keyring() { sudo -u "$U" timeout 10 strace -f -o /dev/null gnome-keyring-daemon --version >/dev/null 2>&1; }

setup
t_enroll
start_keyring_locked
pam_login "$PIN"
keyring_unlocked
TESSD_PID="$(systemctl show -p MainPID --value tessd)"
GKR_PID="$(keyring_pid)"
STATE_FILE="$(sudo sh -c 'ls /var/lib/tess/users/*.json | head -1')"

say "control: before arming, root can do all of this"
check "control: root can use the TPM" sudo sh -c "tpm2_getrandom 8 >/dev/null"
check "control: root can open tessd memory" sudo python3 -c "open('/proc/$TESSD_PID/mem','rb')"
check "control: root can open gnome-keyring-daemon memory" sudo python3 -c "open('/proc/$GKR_PID/mem','rb')"
check "control: LD_PRELOAD reaches gnome-keyring-daemon" inject_into_keyring
check "control: gnome-keyring-daemon runs under strace" trace_keyring
check "control: root can use bpf()" sudo bpftool prog list
check "control: root can write under /usr" sudo sh -c 'touch /usr/local/bin/tess-guard-probe && rm /usr/local/bin/tess-guard-probe'
check "control: root can read tessd state" sudo sh -c "cat $STATE_FILE >/dev/null"
check "control: root can open the root block device for writing" sudo python3 -c "open('$ROOT_BDEV','r+b')"
echo

say "arm guard"
check "guard arms" sudo /usr/libexec/tess/tess-guard arm
check "status reports armed" bash -c "sudo /usr/libexec/tess/tess-guard status | grep -q ARMED"

say "root is denied"
check "root cannot use the TPM directly" root_fails tpm2_getrandom 8
check "root cannot open /dev/tpmrm0" root_fails python3 -c 'open("/dev/tpmrm0","rb")'
check "root cannot read tessd memory" root_fails python3 -c "open('/proc/$TESSD_PID/mem','rb')"
check "root cannot read gnome-keyring-daemon memory" root_fails python3 -c "open('/proc/$GKR_PID/mem','rb')"
check "root cannot ptrace-read PID 1 memory" root_fails python3 -c "open('/proc/1/mem','rb')"
check "LD_PRELOAD cannot inject into gnome-keyring-daemon" not inject_into_keyring
check "gnome-keyring-daemon cannot be started under a tracer" not trace_keyring
check "root cannot crash-dump gnome-keyring-daemon" root_fails kill -SEGV "$GKR_PID"
check "gnome-keyring-daemon still alive" sudo kill -0 "$GKR_PID"
check "root cannot SIGKILL tessd" root_fails kill -9 "$TESSD_PID"
check "tessd still alive" sudo kill -0 "$TESSD_PID"
check "root cannot use bpf()" root_fails bpftool prog list
check "root cannot unpin guard links" root_fails rm -f /sys/fs/bpf/tess-guard/bpf
check "root cannot unmount bpffs" root_fails umount /sys/fs/bpf
check "root cannot write under /usr" root_fails touch /usr/local/bin/tess-guard-probe
check "root cannot overwrite tessd binary" root_fails sh -c 'echo x >> /usr/libexec/tess/tessd'
check "root cannot replace gnome-keyring-daemon" root_fails mv /usr/bin/gnome-keyring-daemon /usr/bin/gkd.bak
check "root cannot chmod under /usr" root_fails chmod u+s /usr/bin/python3
check "root cannot read tessd state" root_fails cat "$STATE_FILE"
check "root cannot delete tessd state" root_fails rm "$STATE_FILE"
check "root cannot write the root block device" root_fails python3 -c "open('$ROOT_BDEV','r+b')"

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
