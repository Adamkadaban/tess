#!/usr/bin/env bash
# End-to-end acceptance on a real TPM (Azure Trusted Launch vTPM). Run on the VM as a sudoer after
# deploy/install.sh. Uses a throwaway user and keyring; never run on a personal machine.
set -uo pipefail
source "$(dirname "$0")/lib.sh"

t_pin_login() {
  say "PIN login"
  start_keyring_locked
  check "keyring locked before login" keyring_locked
  check "pamtester PIN login succeeds" pam_login "$PIN"
  sleep 1
  check "the keyring stays locked, because it needs the password" keyring_locked
}

t_login_screen() {
  say "the login screen takes the password, not the PIN"
  local before; before="$(da_counter)"
  gdm() { printf '%s\n' "$@" | sudo timeout 40 pamtester gdm-password "$U" authenticate 2>&1; }
  leave_seat
  check "it asks for the password only" bash -c "! grep -q PIN <<<\"$(gdm "$PW")\""
  check "the PIN is refused, without a second question" grep -qi fail <<<"$(gdm "$PIN" "$PW")"
  check "without asking the TPM" test "$(da_counter)" -eq "$before"
  check "the password signs in" grep -q successfully <<<"$(gdm "$PW")"
  take_seat
  check "at the lock screen the PIN works" grep -q successfully <<<"$(gdm "$PIN")"
}

# tessd gets the TPM ready while someone types. None of this may cost a sign-in or a try.
t_ready_ahead() {
  say "the TPM is ready before the PIN is typed"
  local before; before="$(da_counter)"
  ask() { user_socket_call root "{\"op\":\"status\",\"user\":\"$U\",\"service\":\"sudo\"}" >/dev/null; sleep 0.3; }
  type_in() { user_socket_call root "{\"op\":\"authenticate\",\"user\":\"$U\",\"token\":\"$1\",\"service\":\"sudo\"}"; }
  ask; sudo tpm2_pcrextend 23:sha256="$(printf 'ab%.0s' {1..32})"
  check "a PCR that does not matter changed while typing" grep -q authenticated <<<"$(type_in "$PIN")"
  check "without asking first" grep -q authenticated <<<"$(type_in "$PIN")"
  ask; ask
  check "after asking twice" grep -q authenticated <<<"$(type_in "$PIN")"
  check "150 times in a row" bash -c "$(declare -f ask type_in user_socket_call); U=$U; for i in \$(seq 150); do [[ \$((i % 3)) == 0 ]] || ask; type_in $PIN | grep -q authenticated || { echo \"stopped at \$i\"; exit 1; }; done"
  check "no try was used" test "$(da_counter)" -eq "$before"
  ask; type_in 000000 >/dev/null
  check "a wrong PIN uses one" test "$(da_counter)" -eq "$((before + 1))"
  check "and the right one still works" grep -q authenticated <<<"$(type_in "$PIN")"
  da_clear
}

t_password_login() {
  say "password login opens the keyring, as without tess"
  start_keyring_locked
  check "pamtester password login succeeds" pam_login "$PW"
  check "items readable after password login" items_readable
}

t_no_keyring_yet() {
  say "a PIN does not become the password of a new keyring"
  stop_keyring
  sudo mv "/home/$U/.local/share/keyrings" /tmp/tess-keyrings
  as_user setsid gnome-keyring-daemon --foreground --components=secrets </dev/null >/dev/null 2>&1 &
  wait_keyring
  check "the PIN signs in" pam_login "$PIN"
  sleep 1
  check "no keyring was made" not sudo test -e "/home/$U/.local/share/keyrings/login.keyring"
  stop_keyring
  sudo rm -rf "/home/$U/.local/share/keyrings"; sudo mv /tmp/tess-keyrings "/home/$U/.local/share/keyrings"
}

t_wrong_pin() {
  say "wrong PIN is rejected by the TPM and counted"
  da_clear
  local before after
  before="$(da_counter)"
  start_keyring_locked
  check "wrong PIN login fails, without a second question" not pam_login 000000 "$PW"
  after="$(da_counter)"
  check "DA counter incremented ($before -> $after)" test "$after" -gt "$before"
  check "keyring still locked" keyring_locked
  check "the right PIN works right after it" pam_login "$PIN"
  stop_keyring
  sudo mv "/home/$U/.local/share/keyrings" /tmp/tess-keyrings
  as_user setsid gnome-keyring-daemon --foreground --components=secrets </dev/null >/dev/null 2>&1 &
  wait_keyring
  check "a wrong PIN is refused without a keyring too" not pam_login 000000 "$PW"
  sleep 1
  check "and does not become the password of a new one" not sudo test -e "/home/$U/.local/share/keyrings/login.keyring"
  stop_keyring
  sudo rm -rf "/home/$U/.local/share/keyrings"; sudo mv /tmp/tess-keyrings "/home/$U/.local/share/keyrings"
  da_clear
}

t_typo_password() {
  say "mistyped password never reaches the TPM"
  da_clear
  local before after
  before="$(da_counter)"
  check "it is refused, without a second question" not pam_login "Wrong-Passw0rd" "$PW"
  after="$(da_counter)"
  check "DA counter unchanged by non-PIN typo ($before -> $after)" test "$after" -eq "$before"
}

t_reserve() {
  say "the last TPM attempt is never used"
  da_clear
  check "the first wrong PIN is refused" not pam_login 111111 "$PW"
  check "and the second" not pam_login 222222 "$PW"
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

t_change_pin() {
  say "changing the PIN"
  local before
  da_clear
  check "with the current PIN" set_pin "$PIN" "$PIN2"
  check "the new one signs in" pam_login "$PIN2"
  before="$(da_counter)"
  check "the old one does not" not pam_login "$PIN" "$PW"
  check "nor does it change the PIN" not set_pin "$PIN" "$PIN"
  check "and the TPM counts both ($before)" test "$(da_counter)" -gt "$before"
  da_clear
  check "with the password" set_pin "$PW" "$PIN"
  check "which signs in" pam_login "$PIN"
}

t_password_change() {
  say "password change through PAM"
  check "passwd as user" user_passwd "$PW" "$PW2"
  start_keyring_locked
  check "new password signs in" pam_login "$PW2"
  check "items readable after password change" items_readable
  check "PIN still works after password change" pam_login "$PIN"
  check "the new password changes the PIN" set_pin "$PW2" "$PIN2"
  check "and the PIN changes it back" set_pin "$PIN2" "$PIN"
}

stored_key() { sudo python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['key'])" "/var/lib/tess/users/$(id -u "$U").json"; }

t_root_reset() {
  say "root changes the password: the PIN goes on as before"
  local before old
  da_clear
  before="$(da_counter)"
  old="$(stored_key)"
  sudo systemctl restart tessd; sleep 0.5
  echo "$U:$PW" | sudo chpasswd
  check "the new password signs in" pam_login "$PW"
  check "but cannot turn on face yet" test "$old" = "$(stored_key)"
  check "no TPM attempt is spent on it" test "$(da_counter)" -eq "$before"
  check "the PIN signs in" pam_login "$PIN"
  check "and connects the new password" test "$old" != "$(stored_key)"
  check "the new password sets a new PIN" set_pin "$PW" "$PIN2"
  check "which signs in" pam_login "$PIN2"
  check "back to the first PIN" set_pin "$PIN2" "$PIN"
  # The keyring still has the older password, with or without tess.
  start_keyring_with "$PW2"
  echo "$U:$PW2" | sudo chpasswd
  check "passwd as user" user_passwd "$PW2" "$PW"
  start_keyring_locked
  check "password and keyring agree again" pam_login "$PW"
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
  check "the current PIN is no help" not set_pin "$PIN" "$PIN2"
  check "setting a new PIN works" set_pin "$PW" "$PIN2"
  start_keyring_locked
  check "the old PIN is gone" not pam_login "$PIN" "$PIN"
  check "the new one signs in" pam_login "$PIN2"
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

t_starts_at_once() {
  say "PIN sign-in does not wait for the face models"
  sudo systemctl restart tessd
  sleep 0.3
  check "tessd answers within a third of a second of starting" status_has '"enrolled": true'
}

t_unprivileged() {
  say "only root can sign anyone in, and tess keeps no password"
  local reply
  reply="$(user_socket_call "$U" "{\"op\":\"authenticate\",\"user\":\"$U\",\"token\":\"$PIN\"}")"
  echo "$reply"
  check "user-level Authenticate denied" grep -q not_permitted <<<"$reply"
  reply="$(user_socket_call root "{\"op\":\"authenticate\",\"user\":\"$U\",\"token\":\"$PIN\"}")"
  echo "$reply"
  check "root sign-in succeeds" grep -q '"result":"authenticated"' <<<"$reply"
  check "the answer has no password in it" bash -c "! grep -qF '$PW' <<<'$reply'"
  check "the length of the PIN is told at the computer" status_has '"pin_length": 6'
  leave_seat
  check "and only there" status_has '"pin_length": 0'
  take_seat
  check "nor has the stored state" bash -c "! sudo grep -rqF '$PW' /var/lib/tess"
  check "not even encrypted" bash -c "! sudo grep -rq '\"password\"' /var/lib/tess"
  check "which only root can read" not sudo -u "$U" ls /var/lib/tess/users
  reply="$(user_socket_call "$U" "{\"op\":\"set_pin\",\"user\":\"$U\",\"proof\":{\"typed\":\"\"},\"pin\":\"$PIN2\"}")"
  echo "$reply"
  check "a program of the user cannot choose a PIN" grep -q wrong_credential <<<"$reply"
  reply="$(user_socket_call nobody "{\"op\":\"turn_off\",\"user\":\"$U\"}")"
  echo "$reply"
  check "another user cannot turn it off" grep -q not_permitted <<<"$reply"
}

t_locked_account() {
  say "a locked account stays locked"
  sudo usermod -L "$U"
  check "the PIN is refused" not pam_login "$PIN" "$PIN"
  check "and so is the password" not pam_login "$PW" "$PW"
  sudo usermod -U "$U"
  check "until it is unlocked" pam_login "$PIN"
}

t_user_id_reused() {
  say "a new account does not inherit the PIN of a deleted one"
  # usermod would refuse while the user has processes.
  sudo sed -i "s/^$U:/tessnew:/" /etc/passwd /etc/shadow
  check "the account has the new name" id tessnew
  check "the new name has no PIN" bash -c "sudo tessctl --user tessnew status --json | grep -q '\"enrolled\": false'"
  check "the old PIN does not sign in" bash -c "! printf '%s\n%s\n' '$PIN' '$PIN' | sudo timeout 40 pamtester $SERVICE tessnew authenticate >/dev/null 2>&1"
  check "its password does" bash -c "printf '%s\n' '$PW' | sudo timeout 40 pamtester $SERVICE tessnew authenticate >/dev/null 2>&1"
  sudo sed -i "s/^tessnew:/$U:/" /etc/passwd /etc/shadow
  check "the owner still can" pam_login "$PIN"
}

t_damaged_state() {
  say "damaged settings"
  local file
  file="/var/lib/tess/users/$(id -u "$U").json"
  sudo cp "$file" /tmp/tess-state; echo '{' | sudo tee "$file" >/dev/null
  start_keyring_locked
  check "the password signs in" pam_login "$PW"
  check "the reason is given" bash -c "sudo -u $U tessctl status 2>&1 | grep -q StateUnreadable"
  check "starting over works" sudo -u "$U" tessctl turn-off
  check "the damaged file is gone" not sudo test -e "$file"
  sudo mv /tmp/tess-state "$file"
  check "a restored file works again" pam_login "$PIN"
}

t_flood() {
  say "one user cannot keep others from signing in"
  sudo -u "$U" timeout 20 python3 -c '
import socket, time
open_ones = []
for _ in range(500):
    s = socket.socket(socket.AF_UNIX); s.connect("/run/tess/tessd.sock"); open_ones.append(s)
time.sleep(15)' &
  local flood=$! t0
  sleep 2
  t0=$(date +%s%3N)
  check "the PIN signs in during a flood" pam_login "$PIN"
  echo "took $(($(date +%s%3N) - t0)) ms"
  check "quickly" test $(($(date +%s%3N) - t0)) -lt 3000
  check "tessd did not restart" test "$(systemctl show -p NRestarts --value tessd)" = 0
  kill "$flood" 2>/dev/null; wait "$flood" 2>/dev/null
}

t_nobody_waits_for_the_tpm() {
  say "someone without a PIN does not wait for the TPM"
  sudo useradd -m tessother 2>/dev/null; echo "tessother:$PW" | sudo chpasswd
  sudo chmod 000 /dev/tpmrm0; sudo systemctl restart tessd
  check "the prompt comes at once and the password works" bash -c "printf '%s\n' '$PW' | sudo timeout 5 pamtester $SERVICE tessother authenticate >/dev/null 2>&1"
  sudo chmod 660 /dev/tpmrm0; sudo systemctl restart tessd
  sudo userdel -r tessother 2>/dev/null
  check "tessd does not pull in the TPM" bash -c "! systemctl show -p Wants --value tessd | grep -q tpm2"
}

# Asks tessd as a user, with the ticket if there is one.
set_pin_with() { user_socket_call "$1" "{\"op\":\"set_pin\",\"user\":\"$U\",\"proof\":{\"ticket\":\"$2\"},\"pin\":\"$3\"}"; }
# What the desktop does when the app asks: its window runs the PAM service polkit-1, then pkexec the helper.
polkit_auth() { printf '%s\n' "$2" | sudo timeout 40 pamtester polkit-1 "$1" authenticate >/dev/null 2>&1; }
helper() { sudo env PKEXEC_UID="$(id -u "$1")" /usr/libexec/tess/authorize; }
authorize() { user_socket_call "$1" "{\"op\":\"prepare\",\"user\":\"$1\"}" >/dev/null; polkit_auth "$1" "$2" && helper "$1"; }

t_ticket() {
  say "a ticket from the authentication window"
  local ticket old
  sudo useradd -m tessother 2>/dev/null; echo "tessother:$PW2" | sudo chpasswd
  check "nobody makes one for themselves" grep -q not_permitted <<<"$(user_socket_call "$U" "{\"op\":\"authorize\",\"user\":\"$U\"}")"
  check "the helper refuses without pkexec" not sudo /usr/libexec/tess/authorize
  check "or without root" not sudo -u "$U" env PKEXEC_UID=0 /usr/libexec/tess/authorize
  check "a made up one is refused" grep -q not_authorized <<<"$(set_pin_with "$U" "" "$PIN2")"
  check "nobody gets one without typing anything" not helper "$U"
  pam_login "$PIN"
  check "a sign-in elsewhere does not count" not helper "$U"
  polkit_auth "$U" "$PIN"
  check "nor does typing it for another program" not helper "$U"
  user_socket_call "$U" "{\"op\":\"prepare\",\"user\":\"$U\"}" >/dev/null; polkit_auth "$U" "$PIN"; sleep 11
  check "nor does one from a while ago" not helper "$U"
  old="$(authorize "$U" "$PIN")"
  check "one answer gives one ticket" not helper "$U"
  ticket="$(authorize "$U" "$PIN")"
  check "an older one is refused" grep -q not_authorized <<<"$(set_pin_with "$U" "$old" "$PIN2")"
  check "someone else's is refused" grep -q not_authorized <<<"$(set_pin_with "$U" "$(authorize tessother "$PW2")" "$PIN2")"
  check "someone else cannot use it" grep -q not_permitted <<<"$(set_pin_with tessother "$ticket" "$PIN2")"
  check "an easy PIN is refused" grep -q "too easy" <<<"$(set_pin_with "$U" "$ticket" 1234)"
  check "it changes the PIN, also after that" grep -q '"ok"' <<<"$(set_pin_with "$U" "$ticket" "$PIN2")"
  check "which signs in" pam_login "$PIN2"
  check "and again, without asking" grep -q '"ok"' <<<"$(set_pin_with "$U" "$ticket" "$PIN")"
  check "which signs in too" pam_login "$PIN"
  sudo systemctl restart tessd; sleep 0.5
  check "a restart of tessd ends it" grep -q not_authorized <<<"$(set_pin_with "$U" "$ticket" "$PIN2")"
  sudo userdel -r tessother 2>/dev/null
}

t_first_pin_by_ticket() {
  say "the first PIN with the authentication window"
  local ticket
  ticket="$(authorize "$U" "$PIN")"
  sudo -u "$U" tessctl turn-off >/dev/null
  check "a ticket earned with the old PIN ends with it" grep -q not_authorized <<<"$(set_pin_with "$U" "$ticket" "$PIN2")"
  check "without a PIN, tess stays out of the way" bash -c "! printf '%s\n' '$PW' | sudo pamtester polkit-1 $U authenticate 2>&1 | grep -q '^PIN'"
  user_socket_call "$U" "{\"op\":\"prepare\",\"user\":\"$U\"}"
  check "sign-in elsewhere does not change" pam_login "$PW"
  check "a wrong password is refused" not polkit_auth "$U" wrong
  check "the password is accepted" polkit_auth "$U" "$PW"
  check "the first PIN is set" grep -q '"ok"' <<<"$(set_pin_with "$U" "$(helper "$U")" "$PIN")"
  check "and signs in" pam_login "$PIN"
  check "the password is connected to face at once" not grep -qx None <<<"$(stored_key)"
}

t_state_lost() {
  say "losing everything tess stored costs nothing"
  sudo systemctl stop tessd
  sudo rm -rf /var/lib/tess/users
  sudo systemctl start tessd
  start_keyring_locked
  check "the password signs in" pam_login "$PW"
  check "and opens the keyring" items_readable
  check "a first PIN needs the password" not set_pin "$PIN" "$PIN"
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
t_pin_login
t_login_screen
t_ready_ahead
t_password_login
t_no_keyring_yet
t_change_pin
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
t_nobody_waits_for_the_tpm
t_locked_account
t_user_id_reused
t_damaged_state
t_flood
t_ticket
t_first_pin_by_ticket
t_state_lost
t_turn_off

stop_keyring
da_clear
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
