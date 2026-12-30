#!/usr/bin/env bash
# Update from a released version and go back again, on a disposable VM. Those before 0.8 cannot read what 0.8 stores.
set -euo pipefail
[[ ${TESS_TEST_VM:-} == yes && -c /dev/tpmrm0 ]] && systemd-detect-virt --quiet --vm || exit 2
old=$(realpath -e "${1:?0.6, 0.7 or 0.8 Debian package}")
new=$(realpath -e "${2:?candidate Debian package}")
old_version=$(dpkg-deb -f "$old" Version)
[[ "$old_version" == 0.6.0 || "$old_version" == 0.7.1 || "$old_version" == 0.8.0 ]]
stored=4
[[ "$old_version" != 0.8.0 ]] || stored=5
[[ "$(dpkg-deb -f "$old" Package)" == tess && "$(dpkg-deb -f "$new" Package)" == tess ]]
source "$(dirname "$0")/lib.sh"

install_package() {
    sudo apt-get install --allow-downgrades --reinstall -qy "$1"
    systemctl is-active --quiet tessd
}

install_package "$old"
setup
t_enroll
[[ $FAIL -eq 0 ]]
state="/var/lib/tess/users/$(id -u "$U").json"
read_field() { sudo python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$state" "$1"; }
[[ "$(read_field version)" == "$stored" ]]
expect_skip=False
if [[ "$old_version" != 0.6.0 ]]; then
    expect_skip=$(read_field face_skip_color)
fi
install_package "$new"
status_has '"enrolled": true'
[[ "$(read_field version)" == 5 && "$(read_field face_skip_color)" == "$expect_skip" ]]
pam_login "$PIN"
start_keyring_locked
pam_login "$PW"
items_readable
before=$(sudo sha256sum "$state")

install_package "$old"
start_keyring_locked
if [[ "$stored" == 5 ]]; then
    status_has '"enrolled": true'
    pam_login "$PIN"
else
    status_has '"enrolled": false'
    not pam_login "$PIN" "$PIN"
fi
pam_login "$PW"
items_readable
[[ "$(sudo sha256sum "$state")" == "$before" ]]

install_package "$new"
status_has '"enrolled": true'
pam_login "$PIN"
echo "The update from $old_version kept the PIN and the settings, and so did going back."
