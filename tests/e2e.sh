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
  check "starting over is refused, because the PIN still works" not bash -c "printf '%s\n' '$PW' | sudo -u $U tessctl --stdin start-over"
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

t_start_over() {
  say "a lost recovery code after a boot-state change does not trap anyone"
  local lost="/home/$U/.local/share/keyrings"
  check "refused while the keyring can still be opened" not bash -c "printf '%s\n' '$PW' | sudo -u $U tessctl --stdin start-over"
  sudo tpm2_pcrextend 16:sha256=0000000000000000000000000000000000000000000000000000000000000001
  check "unenroll cannot work any more" not bash -c "printf '%s\n' '$PW' | sudo -u $U tessctl --stdin unenroll"
  check "a wrong password does not start over" not bash -c "printf 'nope\n' | sudo -u $U tessctl --stdin start-over"
  check "starting over works" bash -c "printf '%s\n' '$PW' | sudo -u $U tessctl --stdin start-over"
  sudo tpm2_pcrreset 16
  check "nobody is enrolled" status_has '"enrolled": false'
  check "the old keyring is kept aside" sudo bash -c "ls $lost/login.unreadable-*"
  start_keyring_with "$PW"
  check "the password opens a new keyring" keyring_unlocked
}

t_lost_code_and_password_reset() {
  say "the PIN alone can hand the keyring to a new password"
  echo "$U:$PW2" | sudo chpasswd
  start_keyring_locked
  check "unenroll with the new password alone fails" not bash -c "printf '%s\n' '$PW2' | sudo -u $U tessctl --stdin unenroll"
  check "and works with the PIN" bash -c "printf '%s\n%s\n' '$PW2' '$PIN' | sudo -u $U tessctl --stdin unenroll --with-pin"
  start_keyring_with "$PW2"
  check "the new password opens the keyring" items_readable
  echo "$U:$PW" | sudo chpasswd
  start_keyring_with "$PW2"
  sudo rm -rf "/home/$U/.local/share/keyrings"
  start_keyring_with "$PW"
  for i in 1 2 3; do printf 'secret-%s' "$i" | as_user secret-tool store --label="e2e $i" app tess-e2e item "$i"; done
}

t_tpm_cleared() {
  say "a cleared TPM"
  sudo tpm2_clear -c platform 2>/dev/null || sudo tpm2_clear -c lockout
  sudo systemctl restart tessd
  check "status says the PIN cannot work" status_has '"boot_state_ok": false'
  check "the recovery code works with the new TPM identity" recover "$RECOVERY"
  start_keyring_locked
  check "and so does the PIN again" pam_login "$PIN"
  sudo tpm2_clear -c platform 2>/dev/null || sudo tpm2_clear -c lockout
  sudo systemctl restart tessd
  check "without the code, starting over works" bash -c "printf '%s\n' '$PW' | sudo -u $U tessctl --stdin start-over"
}

t_give_up() {
  say "PIN, recovery code and TPM all gone"
  check "starting over is refused while the PIN could still work" not bash -c "printf '%s\n' '$PW' | sudo -u $U tessctl --stdin start-over"
  sudo chmod 000 /dev/tpmrm0
  sudo systemctl restart tessd
  check "unenroll cannot work without the TPM" not bash -c "printf '%s\n' '$PW' | sudo -u $U tessctl --stdin unenroll"
  check "giving up the passwords works even then" bash -c "printf '%s\n' '$PW' | sudo -u $U tessctl --stdin start-over --give-up-passwords"
  check "and leaves nobody enrolled" not sudo bash -c "ls /var/lib/tess/users/*.json"
  sudo chmod 660 /dev/tpmrm0
  sudo systemctl restart tessd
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
t_enroll
t_lost_code_and_password_reset
t_enroll
t_start_over
start_keyring_with "$PW"
for i in 1 2 3; do printf 'secret-%s' "$i" | as_user secret-tool store --label="e2e $i" app tess-e2e item "$i"; done
t_enroll
t_tpm_cleared
start_keyring_with "$PW"
for i in 1 2 3; do printf 'secret-%s' "$i" | as_user secret-tool store --label="e2e $i" app tess-e2e item "$i"; done
t_enroll
t_give_up

stop_keyring
da_clear
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
