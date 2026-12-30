# A real GNOME session of a test user, with recordings as the camera. Sourced after lib.sh, with SCENES and MODELS set.
U=tessdesk
PIN=4829
CAM=/var/lib/tess-mock
EXT=tess-face@adamkadaban.github.io
HERE="$(cd "$(dirname "$0")" && pwd)"
SHOTS="${SHOTS:-}"

desk() { sudo "$HERE/desktop.py" "$@"; }
shot() { [[ -z "$SHOTS" ]] || desk shot "$SHOTS/$1.png" || true; }
cam() { sudo ln -sfn "$CAM/$1" "$CAM/current"; }
session() { loginctl list-sessions --no-legend | awk -v u="$U" '$3 == u && $4 == "seat0" {print $1}'; }
in_session() { as_user env WAYLAND_DISPLAY=wayland-0 "$@"; }
hint() { loginctl show-session "$(session)" -p LockedHint --value; }
locked() { [[ "$(hint)" == yes ]]; }
unlocks_within() { for _ in $(seq $(($1 * 10))); do [[ "$(hint)" == no ]] && return 0; sleep 0.1; done; return 1; }
stays_locked() { sleep "$1"; locked; }
# Locking twice would take the keyboard away from a prompt that is already open.
lock_now() { locked && return; sudo loginctl lock-session "$(session)"; for _ in $(seq 50); do locked && break; sleep 0.1; done; sleep 2; }
# The prompt starts with what unlocked last. Most of this is about face, so make that the last one.
LAST="/home/$U/.local/state/tess/last-unlock.json"
lock() {
  sleep 0.5 # The extension saves it after unlocking.
  if ! locked && sudo grep -q '"face":false' "$LAST" 2>/dev/null; then
    sudo sed -i 's/"face":false/"face":true/' "$LAST"
    in_session gnome-extensions disable "$EXT"; in_session gnome-extensions enable "$EXT"; sleep 1
  fi
  lock_now
}
pin_unlock() { locked || return 0; desk key esc; sleep 1; desk type "$PIN"; unlocks_within 8; }
since() { sudo journalctl -u tessd --since "@$1" --no-pager; }
# How often tessd logged this since then. A screen that stays locked shows nothing if nobody asked tessd.
logged() { [[ "$(since "$1" | grep -c "$2")" -ge "$3" ]]; }
# At the greeter with one user in the list, Enter picks that user.
greet() {
  for _ in 1 2 3; do
    for _ in $(seq 40); do loginctl list-sessions --no-legend | grep -q "seat0.*greeter" && break; sleep 0.5; done
    sleep 8
    desk key esc; sleep 1; desk key enter; sleep 3; desk type "$1"$'\n'
    for _ in $(seq 30); do [[ -n "$(session)" ]] && sleep 7 && return 0; sleep 0.5; done
  done
  return 1
}
must() { "$@" || { echo "FAIL: cannot go on"; exit 1; }; }

set_up_desktop() {
  say "setup"
  sudo loginctl terminate-user "$U" 2>/dev/null; sleep 2
  id "$U" >/dev/null 2>&1 || sudo useradd -m -s /bin/bash "$U"
  for other in $(awk -F: -v u="$U" '$3 >= 1000 && $3 < 60000 && $1 != u {print $1}' /etc/passwd); do
    printf '[User]\nSystemAccount=true\n' | sudo tee "/var/lib/AccountsService/users/$other" >/dev/null
  done
  RUN="/run/user/$(id -u "$U")"
  echo "$U:$PW" | sudo chpasswd
  sudo systemctl stop tessd; sudo rm -rf /var/lib/tess/users "/home/$U/.local/share/keyrings"
  sudo install -d /usr/share/tess/models /etc/tess "$CAM"
  sudo install -m 0644 "$MODELS"/{yunet,edgeface_s,sface,frir,flir}.onnx /usr/share/tess/models/
  sudo rm -rf "${CAM:?}"/*; sudo cp -r "$SCENES"/. "$CAM/"; sudo chmod -R a+rX "$CAM"
  cam enroll
  sed "s|^camera = .*|camera = \"mock:$CAM/current\"|" "$HERE/../deploy/face.toml.example" | sudo tee /etc/tess/face.toml >/dev/null
  sudo systemctl start tessd; wait_face; da_clear
  sudo systemctl restart gdm; sleep 3
  must greet "$PW"
  ok "password signs in at the greeter before anything is set up"
  in_session gsettings set org.gnome.desktop.session idle-delay 0
  in_session gsettings set org.gnome.shell welcome-dialog-last-shown-version 999
  desk key esc
}

set_up_face() {
  say "set up a PIN and a face in a real session"
  printf '%s\n%s\n%s\n' "$PW" "$PIN" "$PIN" | in_session tessctl --stdin set-pin >/dev/null
  check "PIN is set up" status_has '"enrolled": true'
  echo "$PIN" | in_session tessctl --stdin face enroll
  check "face is set up, in color too" status_has '"face_in_color": true'
  in_session gnome-extensions enable "$EXT"
}
