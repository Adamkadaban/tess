#!/usr/bin/env bash
# The Tess app in a real GNOME session: a first PIN and a face with one answer in the authentication window, with
# recordings as the camera. Run on the test VM after lockscreen.sh, with the same directories.
#   tests/app.sh SCENES_DIR MODELS_DIR
set -uo pipefail
source "$(dirname "$0")/lib.sh"

SCENES="${1:?scenes dir}"
MODELS="${2:?models dir}"
U=tessdesk
RUN="/run/user/$(id -u "$U")"
CAM=/var/lib/tess-mock
HERE="$(cd "$(dirname "$0")" && pwd)"
SHOTS="${SHOTS:-$(mktemp -d)}"

desk() { sudo "$HERE/desktop.py" "$@"; }
shot() { desk shot "$SHOTS/$1.png"; }
# Pixels of a part of a screenshot, given to a line of Python as `p`, a list of (r, g, b).
pixels() {
  ffmpeg -loglevel error -i "$SHOTS/$1.png" -vf "crop=$2" -f rawvideo -pix_fmt rgb24 - |
    python3 -c "import sys; d = sys.stdin.buffer.read(); p = list(zip(d[::3], d[1::3], d[2::3])); sys.exit(not ($3))"
}
session() { loginctl list-sessions --no-legend | awk -v u="$U" '$3 == u && $4 == "seat0" {print $1}'; }
signs_in() { printf '%s\n' "$1" | sudo timeout 40 pamtester gdm-password "$U" authenticate >/dev/null 2>&1; }
open_app() { sudo pkill -u "$U" -f tess-settings; desk key leftmeta; sleep 2; desk type tess; sleep 2; desk key enter; sleep 5; }

say "setup"
sudo install -d /usr/share/tess/models
sudo install -m 0644 "$MODELS"/{yunet,edgeface_s,sface,frir,flir}.onnx /usr/share/tess/models/
sudo cp -r "$SCENES"/. "$CAM/"; sudo chmod -R a+rX "$CAM"; sudo ln -sfn "$CAM/enroll" "$CAM/current"
as_user tessctl turn-off >/dev/null
sudo systemctl restart tessd; da_clear
if [[ -z "$(session)" ]]; then
  sudo systemctl restart gdm; sleep 14; desk key esc; sleep 1; desk key enter; sleep 3; desk type "$PW"$'\n'; sleep 18
fi
check "someone is signed in" test -n "$(session)"
desk key esc
T=$(date +%s)

say "a PIN and a face with one password"
open_app; shot start
desk key enter; sleep 2; shot pin
desk type $'4829\n4829\n'; sleep 4; shot authentication
check "no PIN before the password" status_has '"enrolled": false'
desk type "$PW"$'\n'; sleep 5; shot offer
check "the PIN is set" status_has '"enrolled": true'
desk key enter; sleep 3; shot face
desk key enter
for i in 1 2 3 4 5 6; do sleep 1; shot "camera$i"; done
# The placeholder has only a few shades.
check "the window shows the camera picture" pixels camera6 100:100:462:275 "len(set(p)) > 40"
for _ in $(seq 40); do status_has '"face_enrolled": true' && break; sleep 1; done; sleep 2; shot face-done
check "the face is set up" status_has '"face_enrolled": true'
# The ring is green only if the window followed every direction.
check "the window showed every direction as done" pixels face-done 420:420:302:115 "sum(g > r + 60 and g > b + 30 for r, g, b in p) > 1500"
desk key enter; sleep 3; shot settings

say "changing the PIN"
sudo systemctl restart tessd; sleep 2
open_app; desk click 512 211; sleep 2; desk type $'6183\n6183\n'; sleep 4; shot change
desk key esc; sleep 2
check "closing the authentication window changes nothing" signs_in 4829
desk key enter; sleep 4; desk type 4829$'\n'; sleep 4; shot changed
check "the current PIN changes it" signs_in 6183

ERRORS="$(sudo journalctl _UID="$(id -u "$U")" --since "@$T" --no-pager | grep -A12 "Traceback")"
echo "$ERRORS" | head -20
check "no errors from the app" test -z "$ERRORS"
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
