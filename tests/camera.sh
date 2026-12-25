#!/usr/bin/env bash
# The real camera path: tessd captures from an emulated infrared USB webcam through the kernel's own
# uvcvideo driver, and refuses every camera but the enrolled one. Run on the test VM only, on Debian's
# standard kernel (`linux-image-amd64`; the cloud kernel has no emulated USB).
#   tests/camera.sh MOCK_SESSIONS_DIR [PERSON]
set -uo pipefail
source "$(dirname "$0")/lib.sh"

SESS="${1:?mock sessions dir}"
P="${2:-0150}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"

face_login() { sudo env XDG_RUNTIME_DIR="$RUN" timeout 30 pamtester "$SERVICE" "$U" authenticate </dev/null >/dev/null 2>&1; }
face_enroll() { echo "$1" | sudo timeout 60 tessctl --stdin --user "$U" face enroll --samples 5; }
log_has() { sudo journalctl -u tessd -n "$1" --no-pager | grep -q "$2"; }
unplug() { sudo systemctl stop tess-usbcam 2>/dev/null; sleep 1; }
plug() { # serial frames
  unplug
  sudo systemd-run -q --unit tess-usbcam --collect "$HERE/tools/mockir/usbcam.py" "$1" "$SESS/$2"
  for _ in $(seq 50); do grep -qs "Fake IR camera" /sys/class/video4linux/video*/name && break; sleep 0.1; done
  sleep 1
}
configure() {
  sed -e "s|^camera = .*|camera = \"$1\"|" -e 's|^liveness = .*|liveness = "passive"|' \
    -e "s|^services = .*|services = [\"$SERVICE\"]|" "$HERE/deploy/face.toml.example" |
    sudo tee /etc/tess/face.toml >/dev/null
  sudo systemctl restart tessd; wait_face
}

say "emulated infrared USB camera"
sudo modprobe -a vhci_hcd uvcvideo || exit 1
configure v4l2:auto
setup
trap 'unplug; leave_seat' EXIT
wait_face
t_enroll
check "PIN sign-in" pam_login "$PIN"
plug SERIAL-A "poses/$P"
grep -H . /sys/class/video4linux/video*/name
check "enroll from the USB camera" face_enroll "$PIN"

say "only the enrolled camera is accepted"
plug SERIAL-A "genuine/$P-01"
check "the enrolled camera signs in" face_login
plug SERIAL-B "genuine/$P-01"
check "the same face from another camera is refused" not face_login
check "tessd noticed the other camera" log_has 6 "denied (FaceOutdated)"
plug SERIAL-A "genuine/$P-01"
check "the enrolled camera still works" face_login
unplug
check "no camera falls back to the PIN" pam_login "$PIN"

say "virtual cameras are refused"
sudo modprobe vivid n_devs=1 || exit 1
sleep 1
NODE="$(grep -ls vivid /sys/class/video4linux/video*/name | head -1 | xargs dirname | xargs basename)"
configure "v4l2:/dev/$NODE"
check "PIN sign-in" pam_login "$PIN"
OUT="$(face_enroll "$PIN" 2>&1)"
echo "$OUT"
check "enrolling from a virtual camera is refused" grep -q "not a USB camera\|not a hardware camera" <<<"$OUT"
sudo modprobe -r vivid

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
