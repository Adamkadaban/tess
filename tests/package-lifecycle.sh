#!/usr/bin/env bash
# Run on the disposable release VM after `tests/reboot.sh prepare`, a reboot, and `tests/reboot.sh`.
set -euo pipefail
[[ ${TESS_TEST_VM:-} == yes && -c /dev/tpmrm0 ]] || { echo 'A disposable test VM is required.' >&2; exit 2; }
pkg=$(realpath "${1:?path to the tested deb}")
source "$(dirname "$0")/lib.sh"
uid=$(id -u "$U")
[[ "$uid" -gt 0 && -f "$pkg" ]]
take_seat
trap leave_seat EXIT
state="/var/lib/tess/users/$uid.json"
before=$(sudo sha256sum "$state")
started=$(date +%s)
sudo loginctl enable-linger "$U"
for _ in $(seq 30); do sudo test -S "$RUN/bus" && break; sleep 1; done
sudo test -S "$RUN/bus"

start_keyring_locked
pam_login "$PIN"
config=$("$(dirname "$0")/../verify/loaded-config.sh")
echo "config-at-reinstall: $config"
keyring_locked
start_keyring_locked
pam_login "$PW"
items_readable
journal=$(sudo journalctl --quiet --no-pager -u tessd --since "@$started" -o cat)
grep -q 'authenticated' <<<"$journal"
for marker in "$PW" "$PIN"; do
    if grep -Fq -- "$marker" <<<"$journal"; then
        echo "A fixture credential was logged." >&2
        exit 1
    fi
done

sudo apt-get remove -qy tess
test "$before" = "$(sudo sha256sum "$state")"
start_keyring_locked
pam_login "$PW"
items_readable
sudo apt-get install -qy "$pkg"
pam_login "$PIN"
sudo apt-get purge -qy tess
sudo test ! -e "$state"
start_keyring_locked
pam_login "$PW"
items_readable
echo "The password and saved items survived removal, reinstall and purge."
