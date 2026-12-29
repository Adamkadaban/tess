# Shared helpers for tess acceptance tests. Sourced; runs on the test VM only.
if [[ ${TESS_TEST_VM:-} != yes ]] || ! systemd-detect-virt --vm --quiet; then
  echo 'Run on the disposable test VM with TESS_TEST_VM=yes.' >&2
  exit 2
fi

U=tesse2e
PW='Correct-Horse-9'
PW2='Battery-Staple-7'
PIN=482913
PIN2=739164
# Where the keyring daemon of the test user listens, as in a real session.
RUN="/run/user/$(id -u "$U" 2>/dev/null || echo 0)"
SERVICE=tess-e2e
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
status_has() { grep -q "$1" <<<"$(sudo -u "$U" tessctl status --json)"; }

da_counter() { printf '%d' "$(sudo tpm2_getcap properties-variable | awk '/TPM2_PT_LOCKOUT_COUNTER/{print $2}')"; }
da_clear() { sudo tpm2_dictionarylockout --clear-lockout >/dev/null; }

# tessd lets the camera look only for whoever is in front of a screen. This pretends to be one.
SEAT=/run/systemd/seats/tess-e2e
take_seat() { sudo mkdir -p "${SEAT%/*}"; echo "ACTIVE_UID=$(id -u "$U")" | sudo tee "$SEAT" >/dev/null; }
leave_seat() { sudo rm -f "$SEAT"; }

# Sign-in works as soon as tessd starts. Face follows once its models are loaded, and 4 seconds have passed.
wait_face() {
  local pid
  pid="$(systemctl show -p MainPID --value tessd)"
  for _ in $(seq 150); do
    sudo journalctl -b -u tessd "_PID=$pid" --no-pager | grep -q "face is ready" && sleep 4 && return 0
    sleep 0.2
  done
  return 1
}

stop_keyring() { sudo pkill -u "$U" -f gnome-keyring-daemon 2>/dev/null || [[ $? -eq 1 ]]; sleep 0.5; }
wait_keyring() { for _ in $(seq 50); do sudo test -S "$RUN/keyring/control" && break; sleep 0.1; done; sleep 0.5; }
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

pam_login() { printf '%s\n' "$@" | sudo env XDG_RUNTIME_DIR="$RUN" timeout 40 pamtester "$SERVICE" "$U" authenticate open_session >/dev/null 2>&1; }
# Stand in for the lock screen while a direct GDM PAM test runs. EOF retires the socket.
with_face_control() (
  coproc CONTROL { as_user timeout 40 python3 -uc '
import json, pwd, os, socket, sys
with socket.socket(socket.AF_UNIX) as s:
    s.connect("/run/tess/tessd.sock")
    s.sendall((json.dumps(dict(op="face_control", user=pwd.getpwuid(os.getuid()).pw_name)) + "\n").encode())
    if json.loads(s.makefile().readline())["result"] != "ok":
        sys.exit(1)
    print("ready")
    sys.stdin.read()'; }
  local fd=${CONTROL[1]} pid=$CONTROL_PID ack
  if read -r ack <&"${CONTROL[0]}" && [[ "$ack" == ready ]]; then "$@"; else false; fi
  local status=$?
  exec {fd}>&-
  wait "$pid"
  return "$status"
)
# Real passwd in the user's session (under a pty), so pam_unix collects the old password like a person would.
user_passwd() {
  { sleep 1; printf '%s\n' "$1"; sleep 1; printf '%s\n' "$2"; sleep 1; printf '%s\n' "$2"; sleep 2; } \
    | as_user timeout 30 script -qec passwd /dev/null >/dev/null 2>&1
}
set_pin() { printf '%s\n%s\n%s\n' "$1" "$2" "$2" | sudo -u "$U" tessctl --stdin set-pin >/dev/null 2>&1; }

user_socket_call() {
  sudo -u "$1" python3 -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/run/tess/tessd.sock")
s.sendall((sys.argv[1] + "\n").encode())
print(s.makefile().readline())' "$2"
}

setup() {
  say "setup"
  if id "$U" >/dev/null 2>&1; then
    sudo pkill -u "$U" 2>/dev/null || [[ $? -eq 1 ]]
    sleep 0.5
  else
    sudo useradd -m -s /bin/bash "$U" || return 1
  fi
  local uid
  uid=$(id -u "$U") && [[ "$uid" -ge 1000 && "$U" == tesse2e ]] || return 1
  RUN="/run/user/$uid"
  trap leave_seat EXIT
  take_seat
  echo "$U:$PW" | sudo chpasswd
  sudo systemctl stop tessd
  sudo rm -rf /var/lib/tess/users
  sudo systemctl start tessd
  sudo tpm2_pcrreset 16
  da_clear
  sudo rm -rf "/home/$U/.local/share/keyrings"
  sudo loginctl enable-linger "$U" || return 1
  sudo systemctl restart "user@$uid.service" || return 1
  for _ in $(seq 30); do sudo test -S "$RUN/bus" && break; sleep 1; done
  sudo test -S "$RUN/bus" || return 1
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
  say "set up a PIN (PCRs 7,16 so a boot-state change can be simulated with debug PCR 16)"
  local before
  before="$(sudo sha256sum "/home/$U/.local/share/keyrings/login.keyring")"
  check "PIN is set" bash -c "printf '%s\n%s\n%s\n' '$PW' '$PIN' '$PIN' | sudo -u $U tessctl --stdin set-pin --pcrs 7,16"
  check "the keyring file is untouched" test "$before" = "$(sudo sha256sum "/home/$U/.local/share/keyrings/login.keyring")"
  check "status shows it" status_has '"enrolled": true'
  as_user tessctl status
}
