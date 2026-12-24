#!/usr/bin/env bash
# tess-guard acceptance: arms the BPF-LSM guard (irreversible until reboot) and checks that root is
# kept away from the TPM, tessd, and the gnome-keyring-daemon holding the login password, while
# sign-in keeps working. Every denial has a control run before arming. Test VM only.
set -uo pipefail
source "$(dirname "$0")/lib.sh"

root_fails() { ! sudo "$@" >/dev/null 2>&1; }
keyring_pid() { pgrep -u "$U" -x gnome-keyring-d | head -1; }
ROOT_BDEV="$(findmnt -no SOURCE /)"
ROOT_DISK="/dev/$(lsblk -no PKNAME "$ROOT_BDEV" | head -1)"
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
# errno of a system call made by root through python, or 0
errno_of() { sudo python3 -c "
import ctypes, fcntl, os, sys
libc = ctypes.CDLL(None, use_errno=True)
$1" 2>/dev/null; }
claim_exe() { errno_of "
fd = os.open('/usr/libexec/tess/tessd', os.O_RDONLY)
r = libc.prctl(35, 13, fd, 0, 0)
print(ctypes.get_errno() if r else 0)"; }
scsi_command() { errno_of "
fd = os.open('$ROOT_DISK', os.O_RDONLY)
try:
    fcntl.ioctl(fd, 0x2285, b'')
    print(0)
except OSError as e:
    print(e.errno)"; }
# The same command from a 32-bit system call.
cat > /tmp/tess-compat.c <<'EOC'
#include <fcntl.h>
#include <stdio.h>
int main(int argc, char **argv) {
  int fd = open(argv[1], O_RDONLY), r = 54;
  __asm__ volatile("int $0x80" : "+a"(r) : "b"(fd), "c"(0x2285), "d"(0) : "memory", "r8", "r9", "r10", "r11");
  printf("%d\n", -r);
}
EOC
gcc -o /tmp/tess-compat /tmp/tess-compat.c
# Device mapper: 0 only asks for the version, 3 creates a device (without a name, so it fails with EINVAL).
dm_command() { errno_of "
import struct
fd = os.open('/dev/mapper/control', os.O_RDONLY)
buf = bytearray(struct.pack('=IIIII', 4, 0, 0, 312, 312) + bytes(292))
try:
    fcntl.ioctl(fd, 0xc138fd00 | $1, buf)
    print(0)
except OSError as e:
    print(e.errno)"; }
# Opens a file by handle once the kernel has forgotten its path. Prints the errno, or where it seems to be.
by_handle() { errno_of "
path, flags = b'$1', $2
h = ctypes.create_string_buffer((128).to_bytes(4, 'little') + bytes(132))
m = ctypes.c_int()
assert libc.name_to_handle_at(-100, path, h, ctypes.byref(m), 0) == 0, ctypes.get_errno()
os.sync()
open('/proc/sys/vm/drop_caches', 'w').write('3')
root = os.open('/', os.O_RDONLY)
fd = libc.open_by_handle_at(root, h, flags)
print(ctypes.get_errno() if fd < 0 else os.readlink(f'/proc/self/fd/{fd}'))"; }
UNUSED=/usr/share/common-licenses/Artistic
# A pipe that sends a crash signal to a process when it can be read.
sigio_crash() { sudo python3 -c "
import fcntl, os
r, w = os.pipe()
fcntl.fcntl(r, 10, 11)
fcntl.fcntl(r, fcntl.F_SETOWN, $1)
fcntl.fcntl(r, fcntl.F_SETFL, os.O_ASYNC)
os.write(w, b'x')"; sleep 0.3; }
sigio_kills() { sudo sleep 60 & sleep 0.3; local pid; pid="$(pgrep -nx sleep)"; sigio_crash "$pid"; ! sudo kill -0 "$pid" 2>/dev/null; }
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
check "control: and the whole disk" sudo python3 -c "open('$ROOT_DISK','r+b')"
check "control: device mapper takes commands through a read-only open" test "$(dm_command 3)" = 22
check "control: a raw disk command gets past permissions" test "$(scsi_command)" != 1
check "control: also from a 32-bit system call" test "$(sudo /tmp/tess-compat "$ROOT_DISK")" != 1
check "control: a file opened by handle is detached from its path" test "$(by_handle $UNUSED os.O_WRONLY)" = /
check "control: a pipe can crash a process" sigio_kills
check "control: only a mapped file stops a process from passing as tessd" test "$(claim_exe)" = 16
check "control: root can limit gnome-keyring-daemon" sudo prlimit --pid "$GKR_PID" --cpu=1000000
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
check "root cannot list tessd state" root_fails ls /var/lib/tess/users
check "root cannot move tessd state away" root_fails mv /var/lib/tess/users /var/lib/tess/aside
check "root cannot move its directory away" root_fails mv /var/lib/tess /var/lib/tess-aside
check "root cannot write the root block device" root_fails python3 -c "open('$ROOT_BDEV','r+b')"
check "root cannot write the whole disk" root_fails python3 -c "open('$ROOT_DISK','r+b')"
check "root cannot change device mappings" test "$(dm_command 3)" = 1
check "device mapper can still report" test "$(dm_command 0)" = 0
check "root cannot send raw disk commands" test "$(scsi_command)" = 1
check "nor from a 32-bit system call" test "$(sudo /tmp/tess-compat "$ROOT_DISK")" = 1
check "root cannot write under /usr by handle" test "$(by_handle $UNUSED os.O_WRONLY)" = 1
check "root cannot read tessd state by handle" test "$(by_handle "$STATE_FILE" os.O_RDONLY)" = 1
check "root cannot empty tessd state" root_fails python3 -c "import os; os.truncate('$STATE_FILE', 0)"
DEEP="/var/tmp/tess-deep$(printf '/d%.0s' {1..40})"
check "files in deep folders can still be written" sudo sh -c "mkdir -p $DEEP && echo x > $DEEP/f && rm -r /var/tmp/tess-deep"
sigio_crash "$GKR_PID"
check "a pipe cannot crash gnome-keyring-daemon" sudo kill -0 "$GKR_PID"
sudo python3 -c "
import fcntl, os
r, w = os.pipe()
fcntl.fcntl(r, 10, 9); fcntl.fcntl(r, fcntl.F_SETOWN, $TESSD_PID); fcntl.fcntl(r, fcntl.F_SETFL, os.O_ASYNC); os.write(w, b'x')"
sleep 0.3
check "or kill tessd" test "$(systemctl show -p MainPID --value tessd)" = "$TESSD_PID"
check "a process cannot pass as tessd" test "$(claim_exe)" = 1
check "other prctl calls still work" sudo python3 -c "
import ctypes
assert ctypes.CDLL(None).prctl(15, b'renamed', 0, 0, 0) == 0"
check "root cannot make gnome-keyring-daemon hit a limit" root_fails prlimit --pid "$GKR_PID" --cpu=1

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
