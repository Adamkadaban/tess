#!/usr/bin/env bash
# Updates Tess while someone is signed in. GNOME goes on running the lock screen that it has loaded, so an old one then
# talks to the new tessd until they sign out. Run on a test VM with a desktop, see lockscreen.sh.
#   tests/upgrade-session.sh OLD.deb NEW.deb SCENES_DIR MODELS_DIR
set -uo pipefail
source "$(dirname "$0")/lib.sh"

old=$(realpath -e "${1:?older Debian package}") || exit 2
new=$(realpath -e "${2:?candidate Debian package}") || exit 2
SCENES="${3:?scenes dir}"
MODELS="${4:?models dir}"
source "$(dirname "$0")/session.sh"

install_package() {
  # The tests replaced the settings, and those have to stay.
  sudo DEBIAN_FRONTEND=noninteractive apt-get install --allow-downgrades --reinstall -qy -o Dpkg::Options::=--force-confold "$1" &&
    [[ "$(dpkg-query -W -f '${Version}' tess)" == "$(dpkg-deb -f "$1" Version)" ]] && wait_face
}
asked_since() { since "$1" | grep -c "op=face ->"; }

must install_package "$old"
set_up_desktop
set_up_face
cam me_still; lock; desk key space
check "face unlocks before the update" unlocks_within 8

say "update with the session open"
must install_package "$new"
lock; T=$(date +%s); desk key space; shot before-pin
check "tessd is new, so face waits for the PIN" stays_locked 5
check "and does not look" test "$(asked_since "$T")" -eq 0
desk type "$PIN"
check "the PIN unlocks" unlocks_within 5

lock; T=$(date +%s); desk key space
if dpkg --compare-versions "$(dpkg-deb -f "$old" Version)" lt 0.8.0; then
  check "face cannot work with the old lock screen" stays_locked 6
  shot sign-out
  check "tessd says why" logged "$T" "op=face -> denied (LockScreenOutdated)" 1
  check "and it asks only once" test "$(asked_since "$T")" -eq 1
  desk type "$PIN"
  check "the PIN still unlocks" unlocks_within 5
  sudo loginctl terminate-user "$U"; sleep 3; must greet "$PW"
  lock; desk key space
  check "after signing out and back in, face unlocks" unlocks_within 8
else
  check "face unlocks without signing out" unlocks_within 8
fi
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
