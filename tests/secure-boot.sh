#!/usr/bin/env bash
# P31 with the real firmware: the PIN outlives an update of Secure Boot's blocklist, and ends when Secure Boot is off.
# Run on the disposable test VM only. It changes the VM's Secure Boot variables.
#   tests/secure-boot.sh prepare           set up a PIN
#   tests/secure-boot.sh update FILE       append Microsoft's signed DBXUpdate.bin, then restart
#   tests/secure-boot.sh updated           after that restart
#   tests/secure-boot.sh off               after a restart with Secure Boot turned off
#   tests/secure-boot.sh on                after a restart with it turned on again
set -uo pipefail
source "$(dirname "$0")/lib.sh"

KEPT=/var/tmp/tess-secure-boot
state() { sudo cat "/var/lib/tess/users/$(id -u "$U").json"; }
digest() { state | python3 -c 'import json, sys; print(json.load(sys.stdin)["pin"]["pcr_digest"])'; }
pcr7() { sudo tpm2_pcrread sha256:7 | tail -1; }
note() { sudo -u "$U" tessctl status --json | python3 -c 'import json, sys; print(json.load(sys.stdin).get("pin_note") or "")'; }
finish() { printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"; [[ "$FAIL" -eq 0 ]]; exit; }

case "${1:-}" in
prepare)
  setup
  check "PIN is set" bash -c "printf '%s\n%s\n%s\n' '$PW' '$PIN' '$PIN' | sudo -u $U tessctl --stdin set-pin >/dev/null"
  check "it signs in" pam_login "$PIN"
  sudo rm -rf "$KEPT"; sudo install -d -m 0777 "$KEPT"
  pcr7 >"$KEPT/pcr7"; digest >"$KEPT/digest"
  finish
  ;;
update)
  sudo python3 - "${2:?signed update}" <<'PY'
import fcntl, struct, sys
path = "/sys/firmware/efi/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
before = len(open(path, "rb").read())
# The kernel protects these files with the immutable flag.
with open(path, "rb") as f:
    flags = bytearray(8)
    fcntl.ioctl(f, 0x80086601, flags)
    value = struct.unpack("<q", flags)[0] & ~0x10
    fcntl.ioctl(f, 0x40086602, struct.pack("<q", value))
# Non-volatile, boot and runtime access, signed with a time, append.
with open(path, "wb", buffering=0) as f:
    f.write(struct.pack("<I", 0x67) + open(sys.argv[1], "rb").read())
after = len(open(path, "rb").read())
print(f"blocklist: {before} -> {after} bytes")
sys.exit(after <= before)
PY
  exit
  ;;
updated)
  take_seat
  say "the firmware blocks more since the restart"
  check "the TPM measured something else" test "$(pcr7)" != "$(cat "$KEPT/pcr7")"
  before="$(da_counter)"
  check "the PIN waits for the password" grep -q "password once" <<<"$(note)"
  check "and is refused until then" not pam_login "$PIN" "$PIN"
  check "without a try of the TPM" test "$(da_counter)" -eq "$before"
  start_keyring_locked
  check "the password signs in" pam_login "$PW"
  check "and opens the keyring" items_readable
  check "then nothing is wrong with the PIN" test -z "$(note)"
  check "it is the same PIN" pam_login "$PIN"
  check "for the new boot state" test "$(digest)" != "$(cat "$KEPT/digest")"
  check "a wrong one is still refused" not pam_login 000000 "$PW"
  check "and counted" test "$(da_counter)" -eq "$((before + 1))"
  da_clear
  check "after tessd restarts too" bash -c "sudo systemctl restart tessd; sleep 1; true"
  check "the PIN signs in" pam_login "$PIN"
  pcr7 >"$KEPT/pcr7"; digest >"$KEPT/digest"
  finish
  ;;
off)
  take_seat
  say "Secure Boot is off"
  check "it really is" grep -q disabled <<<"$(mokutil --sb-state 2>&1)"
  start_keyring_locked
  check "the PIN is refused" not pam_login "$PIN" "$PIN"
  check "the password signs in" pam_login "$PW"
  check "and opens the keyring" items_readable
  check "the user is told why" grep -q "Secure Boot is off" <<<"$(note)"
  check "the PIN stays refused after the password" not pam_login "$PIN" "$PIN"
  check "and nothing was approved" test "$(digest)" = "$(cat "$KEPT/digest")"
  finish
  ;;
on)
  take_seat
  say "Secure Boot is on again"
  check "it really is" grep -q enabled <<<"$(mokutil --sb-state 2>&1)"
  check "the TPM measured what it did before" test "$(pcr7)" = "$(cat "$KEPT/pcr7")"
  check "the PIN is back by itself" pam_login "$PIN"
  finish
  ;;
*)
  sed -n '2,9p' "$0" >&2
  exit 2
  ;;
esac
