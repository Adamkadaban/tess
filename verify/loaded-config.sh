#!/usr/bin/env bash
# Report the file on disk and the bytes parsed by the *currently running* daemon.
set -euo pipefail
[[ ${TESS_TEST_VM:-} == yes ]] && systemd-detect-virt --quiet --vm || exit 2
expected=$(sudo sha256sum /etc/tess/face.toml | cut -d' ' -f1)
for _ in {1..20}; do
    pid=$(systemctl show -p MainPID --value tessd)
    if [[ "$pid" != 0 ]]; then
        observed=$(sudo journalctl -b -u tessd "_PID=$pid" --quiet --no-pager -o cat |
            sed -nE 's/^tessd: face configuration sha256=([0-9a-f]{64})$/\1/p' | tail -1)
        if [[ "$observed" == "$expected" && "$(systemctl show -p MainPID --value tessd)" == "$pid" ]]; then
            printf '%s %s\n' "$expected" "$observed"
            exit 0
        fi
    fi
    sleep 0.25
done
echo "The running daemon did not load the expected configuration." >&2
exit 1
