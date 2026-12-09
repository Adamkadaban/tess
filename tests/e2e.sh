#!/usr/bin/env bash
# End-to-end acceptance on a real TPM (Azure Trusted Launch vTPM). Run on the VM as a sudoer after
# deploy/install.sh. Uses a throwaway user and keyring; never run on a personal machine.
set -uo pipefail

U=tesse2e
PW='Correct-Horse-9'
PW2='Battery-Staple-7'
PIN=482913
RUN=/tmp/tess-e2e-run
SERVICE=tess-e2e
RECOVERY=''
PASS=0
FAIL=0

say() { printf '\n== %s\n' "$*"; }
ok() { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL + 1)); }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
not() { ! "$@"; }

as_user() {
  sudo -u "$U" env HOME="/home/$U" XDG_RUNTIME_DIR="$RUN" DBUS_SESSION_BUS_ADDRESS="unix:path=$RUN/bus" "$@"
}
status_has() { sudo -u "$U" tessctl status --json | grep -q "$1"; }

da_counter() { printf '%d' "$(sudo tpm2_getcap properties-variable | awk '/TPM2_PT_LOCKOUT_COUNTER/{print $2}')"; }
da_clear() { sudo tpm2_dictionarylockout --clear-lockout >/dev/null; }

stop_keyring() { sudo pkill -u "$U" -f gnome-keyring-daemon 2>/dev/null; sleep 0.5; }
wait_keyring() { for _ in $(seq 50); do [[ -S "$RUN/keyring/control" ]] && break; sleep 0.1; done; sleep 0.5; }
start_keyring_locked() {
  stop_keyring
  as_user setsid gnome-keyring-daemon --foreground --components=secrets </dev/null >/dev/null 2>&1 &
  wait_keyring
}
start_keyring_with() {
  stop_keyring
  printf '%s' "$1" | as_user setsid gnome-keyring-daemon --foreground --components=secrets --unlock >/dev/null 2>&1 &
  wait_keyring
}
keyring_locked() {
  as_user busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login \
    org.freedesktop.Secret.Collection Locked 2>/dev/null | grep -q true
}
keyring_unlocked() {
  as_user busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login \
    org.freedesktop.Secret.Collection Locked 2>/dev/null | grep -q false
}
items_readable() {
  for i in 1 2 3; do
    [[ "$(as_user timeout 5 secret-tool lookup app tess-e2e item "$i" 2>/dev/null)" == "secret-$i" ]] || return 1
  done
}

pam_login() { printf '%s\n' "$@" | sudo env XDG_RUNTIME_DIR="$RUN" timeout 40 pamtester "$SERVICE" "$U" authenticate open_session >/dev/null 2>&1; }
# Real passwd as the user (under a pty), so pam_unix collects the old password like a person would.
user_passwd() {
  { sleep 1; printf '%s\n' "$1"; sleep 1; printf '%s\n' "$2"; sleep 1; printf '%s\n' "$2"; sleep 2; } \
    | sudo -u "$U" timeout 30 script -qec passwd /dev/null >/dev/null 2>&1
}
recover() { printf '%s\n%s\n%s\n%s\n' "$1" "$PW" "$PIN" "$PIN" | sudo -u "$U" tessctl --stdin recover >/dev/null 2>&1; }

user_socket_call() {
  sudo -u "$1" python3 -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/run/tess/tessd.sock")
s.sendall((sys.argv[1] + "\n").encode())
print(s.makefile().readline())' "$2"
}

setup() {
  say "setup"
  sudo pkill -u "$U" 2>/dev/null; sleep 0.5
  id "$U" >/dev/null 2>&1 || sudo useradd -m -s /bin/bash "$U"
  echo "$U:$PW" | sudo chpasswd
  sudo systemctl stop tessd
  sudo rm -rf /var/lib/tess/users
  sudo systemctl start tessd
  sudo tpm2_pcrreset 16
  da_clear
  sudo rm -rf "$RUN" "/home/$U/.local/share/keyrings"
  sudo install -d -o "$U" -m 0700 "$RUN"
  as_user dbus-daemon --session --fork --address="unix:path=$RUN/bus" >/dev/null
  sudo tee /etc/pam.d/$SERVICE >/dev/null <<'PAMEOF'
@include common-auth
auth optional pam_gnome_keyring.so
@include common-account
@include common-password
password optional pam_gnome_keyring.so
session optional pam_gnome_keyring.so auto_start
PAMEOF
  start_keyring_with "$PW"
  for i in 1 2 3; do printf 'secret-%s' "$i" | as_user secret-tool store --label="e2e $i" app tess-e2e item "$i"; done
  check "pre-enroll items readable" items_readable
}

t_enroll() {
  say "enroll (PCRs 7,16 so a boot-state change can be simulated with debug PCR 16)"
  local out
  out="$(printf '%s\n%s\n%s\n' "$PW" "$PIN" "$PIN" | as_user tessctl --stdin enroll --pcrs 7,16 2>&1)"
  echo "$out" | grep -v -E '[0-9A-Z]{4}(-[0-9A-Z]{4}){7}'
  RECOVERY="$(echo "$out" | grep -oE '[0-9A-Z]{4}(-[0-9A-Z]{4}){7}' | head -1)"
  check "enroll printed a recovery code" test -n "$RECOVERY"
  check "items survive rekey" items_readable
  start_keyring_with "$PW"
  check "old login password no longer unlocks keyring" keyring_locked
  as_user tessctl status
}

t_pin_login() {
  say "PIN login unlocks keyring through stock pam_gnome_keyring"
  start_keyring_locked
  check "keyring locked before login" keyring_locked
  check "pamtester PIN login succeeds" pam_login "$PIN"
  check "keyring unlocked after PIN login" keyring_unlocked
  check "all items readable after PIN login" items_readable
}

t_password_login() {
  say "password login also unlocks keyring (TPM password binding)"
  start_keyring_locked
  check "pamtester password login succeeds" pam_login "$PW"
  check "keyring unlocked after password login" keyring_unlocked
  check "items readable after password login" items_readable
}

t_wrong_pin() {
  say "wrong PIN is rejected by the TPM and counted"
  da_clear
  local before after
  before="$(da_counter)"
  start_keyring_locked
  check "wrong PIN login fails" not pam_login 000000 000000
  after="$(da_counter)"
  check "DA counter incremented ($before -> $after)" test "$after" -gt "$before"
  check "keyring still locked" keyring_locked
  da_clear
}

t_typo_password() {
  say "mistyped password never reaches the TPM"
  da_clear
  local before after
  before="$(da_counter)"
  pam_login "Wrong-Passw0rd" "Wrong-Passw0rd" || true
  after="$(da_counter)"
  check "DA counter unchanged by non-PIN typo ($before -> $after)" test "$after" -eq "$before"
}

t_reserve() {
  say "TPM attempt reserve keeps the password path alive"
  da_clear
  pam_login 111111 111111 || true
  pam_login 222222 222222 || true
  local c
  c="$(da_counter)"
  echo "DA counter now $c"
  check "PIN reported unavailable at max-1" status_has '"pin_available": false'
  start_keyring_locked
  check "correct PIN refused while throttled" not pam_login "$PIN" "$PIN"
  check "DA counter did not grow past reserve" test "$(da_counter)" -eq "$c"
  start_keyring_locked
  check "password still unlocks keyring at max-1" pam_login "$PW"
  check "items readable via reserved attempt" items_readable
  da_clear
}

t_password_change() {
  say "password change through PAM rebinds the TPM password binding"
  check "passwd as user" user_passwd "$PW" "$PW2"
  start_keyring_locked
  check "new password unlocks keyring" pam_login "$PW2"
  check "items readable after password change" items_readable
  start_keyring_locked
  check "PIN still works after password change" pam_login "$PIN"
  check "keyring unlocked by PIN after password change" keyring_unlocked
}

t_root_reset() {
  say "root password reset is detected as stale, costs no TPM attempt"
  da_clear
  echo "$U:$PW" | sudo chpasswd
  local before after
  before="$(da_counter)"
  start_keyring_locked
  check "login still succeeds via pam_unix" pam_login "$PW"
  after="$(da_counter)"
  check "no DA attempt spent on stale binding ($before -> $after)" test "$after" -eq "$before"
  check "keyring stays locked (binding stale)" keyring_locked
  check "recover rebinds password" recover "$RECOVERY"
  start_keyring_locked
  check "password unlocks keyring after recover" pam_login "$PW"
  check "keyring unlocked after recover" keyring_unlocked
}

t_boot_state() {
  say "boot-state change blocks unseal; recovery re-binds"
  da_clear
  sudo tpm2_pcrextend 16:sha256=0000000000000000000000000000000000000000000000000000000000000001
  local before
  before="$(da_counter)"
  check "status reports changed boot state" status_has '"boot_state_ok": false'
  start_keyring_locked
  pam_login "$PIN" "$PIN" || true
  check "keyring locked after boot-state change" keyring_locked
  check "no DA attempt spent on PCR mismatch" test "$(da_counter)" -eq "$before"
  check "recover under new boot state" recover "$RECOVERY"
  start_keyring_locked
  check "PIN works after recovery" pam_login "$PIN"
  check "items readable after recovery" items_readable
  sudo tpm2_pcrreset 16
  recover "$RECOVERY"
}

t_wrong_recovery() {
  say "wrong recovery code rejected"
  check "bogus code rejected" not recover 'AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA'
}

t_daemon_down() {
  say "tessd stopped: login falls through to pam_unix"
  sudo systemctl stop tessd
  local t0=$SECONDS
  check "password login works without tessd" pam_login "$PW"
  check "bounded (<5s)" test $((SECONDS - t0)) -lt 5
  sudo systemctl start tessd
  sleep 0.5
}

t_daemon_hung() {
  say "tessd hung: login never freezes"
  local pid t0 dt
  pid="$(systemctl show -p MainPID --value tessd)"
  sudo kill -STOP "$pid"
  t0=$SECONDS
  check "password login works with hung tessd" pam_login "$PW"
  dt=$((SECONDS - t0))
  check "bounded by status timeout (${dt}s < 8s)" test "$dt" -lt 8
  sudo kill -CONT "$pid"
}

t_unprivileged() {
  say "non-root callers cannot obtain the keyring secret"
  local reply
  reply="$(user_socket_call "$U" "{\"op\":\"authenticate\",\"user\":\"$U\",\"token\":\"$PIN\"}")"
  echo "$reply"
  check "user-level Authenticate denied" grep -q not_permitted <<<"$reply"
  reply="$(user_socket_call nobody "{\"op\":\"unenroll\",\"user\":\"$U\",\"password\":\"x\"}")"
  echo "$reply"
  check "other user cannot unenroll" grep -q not_permitted <<<"$reply"
}

t_unenroll() {
  say "unenroll hands the keyring back to the login password"
  start_keyring_locked
  pam_login "$PIN"
  check "unenroll" bash -c "printf '%s\n' '$PW' | sudo -u $U env XDG_RUNTIME_DIR=$RUN DBUS_SESSION_BUS_ADDRESS=unix:path=$RUN/bus tessctl --stdin unenroll"
  start_keyring_with "$PW"
  check "login password unlocks keyring again" keyring_unlocked
  check "items intact after unenroll" items_readable
  check "status shows not enrolled" status_has '"enrolled": false'
}

setup
t_enroll
t_pin_login
t_password_login
t_wrong_pin
t_typo_password
t_reserve
t_password_change
t_root_reset
t_boot_state
t_wrong_recovery
t_daemon_down
t_daemon_hung
t_unprivileged
t_unenroll

stop_keyring
da_clear
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
