#!/usr/bin/env bash
# The real GNOME greeter and lock screen, driven with a virtual keyboard, with recordings as the camera.
# Run on a test VM with a desktop (gdm3, gnome-shell, python3-evdev, ffmpeg), after deploy/install.sh.
#   tests/lockscreen.sh SCENES_DIR MODELS_DIR
#
# SCENES_DIR holds sessions with a color sensor, made with tools/mockir/{flash,color}.py, all but enroll with
# color.py --enrolled SCENES_DIR/enroll: enroll, me and
# me_still (the same person, turning their head or not), me_dark and me_dark_still (the same without
# light), other (someone else), gray_print_still (the same person in infrared, but gray in color),
# someone_in_color (the same person in infrared, turning their head, but someone else in color).
set -uo pipefail
source "$(dirname "$0")/lib.sh"

SCENES="${1:?scenes dir}"
MODELS="${2:?models dir}"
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

say "set up a PIN and a face in a real session"
printf '%s\n%s\n%s\n' "$PW" "$PIN" "$PIN" | in_session tessctl --stdin set-pin >/dev/null
check "PIN is set up" status_has '"enrolled": true'
echo "$PIN" | in_session tessctl --stdin face enroll
check "face is set up, in color too" status_has '"face_in_color": true'
in_session gnome-extensions enable "$EXT"

say "the login screen takes the password only"
sudo loginctl terminate-user "$U"; sleep 3; sudo systemctl restart tessd; wait_face
cam me_still; T=$(date +%s)
greet "$PIN" && bad "the PIN signed in" || ok "the PIN does not sign in"
desk key esc; sleep 2
must greet "$PW"
ok "the password does"
check "and opens the keyring" keyring_unlocked
check "face was not tried at the greeter" bash -c "! sudo journalctl -u tessd --since @$T --no-pager | grep -q 'op=face '"
shot signed-in

say "skipping the default color check needs approval"
check "color is checked on a new setup" status_has '"face_skip_color": false'
check "the user can opt out with the PIN" bash -c "echo $PIN | sudo -u $U tessctl --stdin face skip-color true >/dev/null"
check "the approved choice is stored" status_has '"face_skip_color": true'
cam me_dark_still; lock; desk key space; T=$(date +%s%3N)
check "looking is enough in the dark too" unlocks_within 8
echo "unlocked after $(( $(date +%s%3N) - T )) ms"
cam other; lock; desk key space
check "someone else stays locked out" stays_locked 5
pin_unlock
check "the color check is switched on" in_session tessctl face skip-color false
check "skipping it again needs the PIN" not bash -c "echo 5555 | sudo -u $U tessctl --stdin face skip-color true >/dev/null 2>&1"
da_clear

say "face at the lock screen"
cam me_still; lock; desk key space; sleep 0.4; shot looking
check "looking at the camera unlocks, with nothing typed" unlocks_within 8
cam other; lock; T=$(date +%s); desk key space
check "someone else stays locked out" stays_locked 4
shot someone-else
desk type "$PIN"
check "typing the PIN works while face keeps trying" unlocks_within 4

cam me_dark_still; lock; T=$(date +%s); desk key space; sleep 4; desk key 4; sleep 1
check "the first digit stops the camera" bash -c "sudo journalctl -u tessd --since @$T --no-pager | grep -q 'op=face_cancel -> ok' && sudo journalctl -u tessd --since @$T --no-pager | grep -q 'op=face -> denied'"
cam me_still
check "and face does not unlock behind a half typed PIN" stays_locked 6
desk type 829
check "finishing the PIN does" unlocks_within 4

cam me_dark_still; lock; T=$(date +%s); desk key space; sleep 3; desk key right; sleep 1
check "choosing PIN stops the camera too" bash -c "sudo journalctl -u tessd --since @$T --no-pager | grep -q 'op=face_cancel -> ok'"
cam me_still
check "and face does not unlock after that" stays_locked 6
desk type "$PIN"
check "but the PIN does" unlocks_within 5

say "the PIN without Enter"
check "tess knows its length" status_has '"pin_length": 4'
cam me_dark_still; lock; desk key space; sleep 1; shot face
desk type 482; sleep 1.5; shot pin
check "three digits are not enough" locked
desk type 9
check "the last digit unlocks" unlocks_within 4

lock; desk key space; sleep 1; T=$(date +%s); desk type 1111; sleep 2.5; shot wrong-pin
check "a wrong PIN stays locked" locked
check "because tessd refused it" logged "$T" "op=authenticate -> denied (WrongCredential)" 1
desk type "$PIN"
check "the right one works right after it" unlocks_within 5
check "because tessd took it" logged "$T" "op=authenticate -> authenticated via Pin" 1

say "a password that starts with digits"
echo "$U:2024-Winter" | sudo chpasswd
da_clear; before="$(da_counter)"
lock; desk key space; sleep 1; desk type 2024-Winter; sleep 1; shot password
check "waits for Enter" locked
desk key enter
check "and unlocks" unlocks_within 8
check "without a try of the PIN" test "$(da_counter)" -eq "$before"
echo "$U:$PW" | sudo chpasswd
lock; desk key space; sleep 1; desk type 48; sleep 1; shot digits-after-password
check "digits then go to the password, because that was used last" stays_locked 1
desk key backspace backspace left; sleep 1; desk type "$PIN"
check "the PIN can be chosen with an arrow key" unlocks_within 5

say "too many wrong PINs"
da_clear; before="$(da_counter)"
lock; desk key space; sleep 1; desk type 1111; sleep 3; desk type 2222; sleep 3; shot too-many-pins
da_max="$(da_counter)"; desk type "$PIN"
check "both wrong PINs were counted" test "$da_max" -eq "$((before + 2))"
check "the PIN is off" stays_locked 3
check "and was not tried" test "$(da_counter)" -eq "$da_max"
desk key ctrl+a; desk type "$PW"$'\n'
check "the password unlocks" unlocks_within 8
da_clear
lock; desk key space; sleep 1; desk type "$PIN"
check "with tries left again, digits go to the PIN as before" unlocks_within 5

say "three wrong PINs, with Escape before the answer"
lock; T=$(date +%s); desk key space; sleep 1
for wrong in 1111 2222 3333; do desk type "$wrong"; sleep 1; desk key esc; sleep 4; da_clear; done
check "tessd refused each" logged "$T" "op=authenticate -> denied (WrongCredential)" 3
desk key space; sleep 1; desk type "$PIN"; sleep 1; shot press-enter
check "the PIN now waits for Enter" stays_locked 3
desk key enter
check "and unlocks with it" unlocks_within 5
da_clear; lock; desk key space; sleep 1; desk type "$PIN"
check "after that it needs no Enter again" unlocks_within 5

say "asking the camera to look again"
cam other; lock; T=$(date +%s); desk key space; sleep 22; shot not-recognized
check "it gave up" locked
check "after looking" logged "$T" "op=face -> denied (FaceNoMatch)" 1
cam me_still; desk key enter
check "Enter makes it look again" unlocks_within 8

say "starting with what unlocked last"
no_face_since() { ! since "$1" | grep -q "op=face "; }
cam other; lock; desk key space; sleep 1; desk type "$PIN"
check "the PIN unlocks" unlocks_within 5
cam me_still; T=$(date +%s); lock_now; desk key space
check "then the camera stays off the next time" stays_locked 7
check "and was not even asked" no_face_since "$T"
shot last-pin; desk key left
check "face unlocks once it is chosen" unlocks_within 8
lock_now; desk key space
check "and then by itself again" unlocks_within 8
cam other; lock_now; desk key space; sleep 1; desk type "$PIN"
check "the PIN unlocks" unlocks_within 5
sudo loginctl terminate-user "$U"; sleep 3; must greet "$PW"
cam me_still; T=$(date +%s); lock_now; desk key space; sleep 2; shot last-pin-later
check "signing out does not change that" stays_locked 6
check "nor does the password at the login screen" no_face_since "$T"
desk type "$PIN"
check "the PIN unlocks right away" unlocks_within 5

say "typing right away"
cam me_still; lock; T=$(date +%s); desk key 4 8
check "face does not unlock behind digits that woke the screen" stays_locked 7
check "and was not even tried after them" bash -c "! sudo journalctl -u tessd --since @$T --no-pager | grep -q 'op=face -> authenticated'"
desk type 29
check "finishing the PIN unlocks" unlocks_within 5

say "pictures"
sleep 20 # tess remembers for a while that it was dark
cam gray_print_still; lock; desk key space
check "a perfect infrared print that is gray in color stays locked" stays_locked 9
shot print
pin_unlock

sleep 20
cam someone_in_color; lock; T=$(date +%s); desk key space
check "someone else in color stays locked out, even with a head turn" stays_locked 9
check "because tessd did not recognize them" logged "$T" "op=face -> denied (FaceNoMatch)" 1
pin_unlock

say "always ask for a head turn"
check "switched on" in_session tessctl face always-turn true
cam me_still; lock; desk key space; sleep 5; shot turn
check "looking alone is no longer enough" stays_locked 4
pin_unlock
cam me; lock; desk key space
check "turning the head unlocks" unlocks_within 12
check "switching it off with a wrong PIN is refused" not bash -c "echo 5555 | sudo -u $U tessctl --stdin face always-turn false >/dev/null 2>&1"
check "and works with the right one" bash -c "echo $PIN | sudo -u $U tessctl --stdin face always-turn false >/dev/null"

say "always check in color"
cam me_dark; lock; desk key space
check "in the dark, a head turn is enough" unlocks_within 25
check "switched on" in_session tessctl face color-only true
lock; desk key space; sleep 12; shot too-dark
check "now it is not" stays_locked 14
desk key enter
check "not after trying again either" stays_locked 26
pin_unlock
cam me_still; lock; desk key space
check "after typing, face unlocks in the light" unlocks_within 12
check "switching it off needs the PIN" not bash -c "echo 5555 | sudo -u $U tessctl --stdin face color-only false >/dev/null 2>&1"
da_clear
check "and works with it" bash -c "echo $PIN | sudo -u $U tessctl --stdin face color-only false >/dev/null"

say "waking the screen is enough"
cam me_still
in_session gsettings set org.gnome.desktop.screensaver lock-delay 0
in_session gsettings set org.gnome.desktop.session idle-delay 5
sleep 20
check "the idle session locked itself" locked
in_session gsettings set org.gnome.desktop.session idle-delay 60 # or it blanks again while face is looking
desk key shift
check "one key press that opens no prompt by itself lets face unlock" unlocks_within 10
in_session gsettings set org.gnome.desktop.session idle-delay 0

say "limits"
cam other; lock
for _ in 1 2 3; do desk key esc; sleep 1; desk key space; sleep 8; done
shot too-many
cam me_still; desk key esc; sleep 1; desk key space
check "after five failures face stays off, even for the right person" stays_locked 7
check "the PIN still works" pin_unlock
lock; desk key space
check "and turns face back on" unlocks_within 8
sudo systemctl stop tessd; lock; desk key space; sleep 1.5; desk type "$PW"$'\n'
check "without tessd the password unlocks" unlocks_within 10
sudo systemctl start tessd

ERRORS="$(sudo journalctl -b _UID="$(id -u "$U")" --no-pager | grep -A3 "JS ERROR" | grep "$EXT")"
echo "$ERRORS" | head
check "no errors from the extension" test -z "$ERRORS"
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
