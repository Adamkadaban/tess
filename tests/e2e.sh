#!/usr/bin/env bash
# End-to-end acceptance on a real TPM (Azure Trusted Launch vTPM). Run on the VM as a sudoer after
# deploy/install.sh. Uses a throwaway user and keyring; never run on a personal machine.
set -uo pipefail
source "$(dirname "$0")/lib.sh"

t_pin_login() {
  say "PIN login: tessd unlocks the keyring itself"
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

t_keyring_crash() {
  say "saved passwords survive the keyring daemon crashing"
  sudo pkill -ABRT -u "$U" -f gnome-keyring-daemon
  sleep 0.5
  start_keyring_locked
  check "PIN sign-in after the crash" pam_login "$PIN"
  check "every item is still there" items_readable
}

t_starts_at_once() {
  say "PIN sign-in does not wait for the face models"
  sudo systemctl restart tessd
  sleep 0.3
  check "tessd answers within a third of a second of starting" status_has '"enrolled": true'
}

t_unprivileged() {
  say "non-root callers cannot obtain the keyring secret"
  local reply
  reply="$(user_socket_call "$U" "{\"op\":\"authenticate\",\"user\":\"$U\",\"token\":\"$PIN\"}")"
  echo "$reply"
  check "user-level Authenticate denied" grep -q not_permitted <<<"$reply"
  reply="$(user_socket_call root "{\"op\":\"authenticate\",\"user\":\"$U\",\"token\":\"$PIN\"}")"
  echo "$reply"
  check "root sign-in succeeds" grep -q '"result":"authenticated"' <<<"$reply"
  check "tessd never returns the keyring secret, even to root" bash -c "! grep -qiE 'secret|[0-9a-f]{64}' <<<'$reply'"
  reply="$(user_socket_call nobody "{\"op\":\"unenroll\",\"user\":\"$U\",\"password\":\"x\"}")"
  echo "$reply"
  check "other user cannot unenroll" grep -q not_permitted <<<"$reply"
}

t_unenroll() {
  say "unenroll hands the keyring back to the login password"
  start_keyring_locked
  pam_login "$PIN"
  check "unenroll" bash -c "printf '%s\n' '$PW' | sudo -u $U tessctl --stdin unenroll"
  start_keyring_with "$PW"
  check "login password unlocks keyring again" keyring_unlocked
  check "items intact after unenroll" items_readable
  check "status shows not enrolled" status_has '"enrolled": false'
}

setup
t_enroll
t_keyring_crash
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
t_starts_at_once
t_unprivileged
t_unenroll

stop_keyring
da_clear
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
