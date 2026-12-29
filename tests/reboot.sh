#!/usr/bin/env bash
# After a restart of the test VM: the PIN is still set up and signs in. Run after e2e.sh and a reboot, with a
# PIN set up for the test user (`tests/reboot.sh prepare`).
set -uo pipefail
source "$(dirname "$0")/lib.sh"

if [[ "${1:-}" == prepare ]]; then
  setup
  t_enroll
  [[ "$FAIL" -eq 0 ]] || exit 1
  echo "now restart and run tests/reboot.sh"
  exit
fi

say "after a restart"
check "tessd running" systemctl is-active --quiet tessd
check "the PIN is still set up" status_has '"enrolled": true'
check "the boot state is the same" status_has '"boot_state_ok": true'
check "the PIN signs in" pam_login "$PIN"
check "the password signs in" pam_login "$PW"
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
