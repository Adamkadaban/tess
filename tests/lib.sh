# Shared helpers for tess acceptance tests. Sourced; runs on the test VM only.

U=tesse2e
PW='Correct-Horse-9'
PW2='Battery-Staple-7'
PIN=482913
# tessd delivers the keyring secret to /run/user/<uid>/keyring/control, as in a real session.
RUN="/run/user/$(id -u "$U" 2>/dev/null || echo 0)"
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

# Sign-in works as soon as tessd starts; face follows once its models are loaded.
wait_face() {
  local pid
  pid="$(systemctl show -p MainPID --value tessd)"
  for _ in $(seq 150); do
    sudo journalctl -u tessd "_PID=$pid" --no-pager | grep -q "face re-authentication enabled" && return 0
    sleep 0.2
  done
  return 1
}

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
# tessd unlocks asynchronously after a sign-in, so allow it a few seconds.
keyring_unlocked() {
  for _ in $(seq 40); do
    as_user busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login \
      org.freedesktop.Secret.Collection Locked 2>/dev/null | grep -q false && return 0
    sleep 0.25
  done
  return 1
}
items_readable() {
  keyring_unlocked || return 1
  for i in 1 2 3; do
    [[ "$(as_user timeout 5 secret-tool lookup app tess-e2e item "$i" 2>/dev/null)" == "secret-$i" ]] || return 1
  done
}

items_readable_or_after_sign_in() { items_readable || { pam_login "$PIN" && items_readable; }; }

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
  RUN="/run/user/$(id -u "$U")"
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
  # gnome-keyring-daemon occasionally crashes when a D-Bus client leaves mid-request (an assertion in
  # invoke_get_property_in_idle_cb) and comes back locked, so allow for one sign-in.
  check "items survive rekey" items_readable_or_after_sign_in
  start_keyring_with "$PW"
  check "old login password no longer unlocks keyring" keyring_locked
  as_user tessctl status
}

