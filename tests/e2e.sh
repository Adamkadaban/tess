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
  say "password login also unlocks keyring"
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
  say "the last TPM attempt is never used"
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
  check "and the items are readable" items_readable
  da_clear
}

t_password_change() {
  say "password change through PAM"
  check "passwd as user" user_passwd "$PW" "$PW2"
  start_keyring_locked
  check "new password unlocks keyring" pam_login "$PW2"
  check "items readable after password change" items_readable
  start_keyring_locked
  check "PIN still works after password change" pam_login "$PIN"
  check "keyring unlocked by PIN after password change" keyring_unlocked
}

t_root_reset() {
  say "root changes the password: the PIN goes on as before"
  local before
  da_clear
  before="$(da_counter)"
  echo "$U:$PW" | sudo chpasswd
  start_keyring_locked
  check "the new password signs in" pam_login "$PW"
  check "no TPM attempt is spent on it" test "$(da_counter)" -eq "$before"
  start_keyring_locked
  check "the PIN signs in" pam_login "$PIN"
  check "and still opens the keyring, which has the old password" items_readable
  check "a new PIN is refused, because it would discard the old password" not set_pin "$PW" "$PIN2"
  start_keyring_locked
  check "so the PIN still opens the keyring" pam_login "$PIN"
  check "with every item" items_readable
  echo "$U:$PW2" | sudo chpasswd
  check "with the old password back, a new PIN is fine" set_pin "$PW2" "$PIN"
  check "passwd as user" user_passwd "$PW2" "$PW"
  start_keyring_locked
  check "PIN and keyring follow" pam_login "$PIN"
  check "items readable" items_readable
}

t_boot_state() {
  say "a changed boot state stops the PIN and nothing else"
  local before
  da_clear
  sudo tpm2_pcrextend 16:sha256=0000000000000000000000000000000000000000000000000000000000000001
  before="$(da_counter)"
  check "status reports it" status_has '"boot_state_ok": false'
  start_keyring_locked
  check "the PIN is refused" not pam_login "$PIN" "$PIN"
  check "without spending a TPM attempt" test "$(da_counter)" -eq "$before"
  check "the user is told" bash -c "printf '%s\n' '$PW' | sudo pamtester $SERVICE $U authenticate 2>&1 | grep -q 'Your PIN stopped working'"
  start_keyring_locked
  check "the password signs in" pam_login "$PW"
  check "and opens the keyring" items_readable
  check "a new PIN needs the right password" not set_pin wrong "$PIN"
  check "setting a new PIN works" set_pin "$PW" "$PIN2"
  start_keyring_locked
  check "the old PIN is gone" not pam_login "$PIN" "$PIN"
  check "the new one signs in" pam_login "$PIN2"
  check "and opens the keyring" items_readable
  sudo tpm2_pcrreset 16
  da_clear
  check "back to the first PIN" set_pin "$PW" "$PIN"
}

t_tpm_cleared() {
  say "a cleared TPM"
  sudo tpm2_clear -c platform 2>/dev/null || sudo tpm2_clear -c lockout
  sudo systemctl restart tessd
  check "status says the PIN cannot work" status_has '"boot_state_ok": false'
  start_keyring_locked
  check "the password signs in" pam_login "$PW"
  check "and opens the keyring" items_readable
  check "a new PIN can be set" set_pin "$PW" "$PIN"
  start_keyring_locked
  check "and works" pam_login "$PIN"
}

t_tpm_gone() {
  say "no TPM at all"
  sudo chmod 000 /dev/tpmrm0
  sudo systemctl restart tessd
  start_keyring_locked
  check "the password signs in" pam_login "$PW"
  check "and opens the keyring" items_readable
  check "a new PIN is refused with a reason" bash -c "printf '%s\n4829\n4829\n' '$PW' | sudo -u $U tessctl --stdin set-pin 2>&1 | grep -q TPM"
  sudo chmod 660 /dev/tpmrm0
  sudo systemctl restart tessd
  start_keyring_locked
  check "the PIN is back with the TPM" pam_login "$PIN"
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
  say "nobody gets the password out of tess"
  local reply
  reply="$(user_socket_call "$U" "{\"op\":\"authenticate\",\"user\":\"$U\",\"token\":\"$PIN\"}")"
  echo "$reply"
  check "user-level Authenticate denied" grep -q not_permitted <<<"$reply"
  reply="$(user_socket_call root "{\"op\":\"authenticate\",\"user\":\"$U\",\"token\":\"$PIN\"}")"
  echo "$reply"
  check "root sign-in succeeds" grep -q '"result":"authenticated"' <<<"$reply"
  check "the answer has no password in it" bash -c "! grep -qF '$PW' <<<'$reply'"
  check "nor has the stored state" bash -c "! sudo grep -rqF '$PW' /var/lib/tess"
  check "which only root can read" not sudo -u "$U" ls /var/lib/tess/users
  reply="$(user_socket_call nobody "{\"op\":\"turn_off\",\"user\":\"$U\"}")"
  echo "$reply"
  check "another user cannot turn it off" grep -q not_permitted <<<"$reply"
}

t_state_lost() {
  say "losing everything tess stored costs nothing"
  sudo systemctl stop tessd
  sudo rm -rf /var/lib/tess/users
  sudo systemctl start tessd
  start_keyring_locked
  check "the password signs in" pam_login "$PW"
  check "and opens the keyring" items_readable
  check "a PIN can be set up again" set_pin "$PW" "$PIN"
}

t_turn_off() {
  say "turning it off"
  check "turn off" sudo -u "$U" tessctl turn-off
  check "status shows it" status_has '"enrolled": false'
  start_keyring_locked
  check "the PIN is refused" not pam_login "$PIN" "$PIN"
  check "the password signs in" pam_login "$PW"
  start_keyring_with "$PW"
  check "and opens the keyring with nothing lost" items_readable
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
t_daemon_down
t_daemon_hung
t_starts_at_once
t_unprivileged
t_tpm_cleared
t_tpm_gone
t_state_lost
t_turn_off

stop_keyring
da_clear
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
