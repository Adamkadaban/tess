#!/usr/bin/env bash
# Check one candidate on a dedicated VM. Nothing is signed or published by this script.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
export LC_ALL=C
umask 077
[[ ${TESS_TEST_VM:-} == yes && -c /dev/tpmrm0 ]] || { echo 'Use the disposable release VM.' >&2; exit 2; }
[[ -z "$(git status --porcelain)" ]] || { echo 'The release checkout must be clean.' >&2; exit 1; }
commit=$(git rev-parse HEAD)
version=$(python3 verify/version.py)
arch=$(dpkg --print-architecture)
work="$PWD/target/release-evidence/$commit/$arch"
package="tess_${version}_${arch}.deb"
record="$work/checksums"
boot=/proc/sys/kernel/random/boot_id

checked() {
    local name=$1 began pair seen
    shift
    echo "Checking $name"
    began=$(date +%s)
    "$@" >"$work/$name.log" 2>&1 || { tail -30 "$work/$name.log" >&2; return 1; }
    (cd "$work" && sha256sum "$name.log") >>"$record"
    case "$name" in
        install|upgrade-*|session-*|acceptance|face|camera|lockscreen|app|prepare-reboot|reboot|lifecycle)
            if [[ "$name" == lifecycle ]]; then
                # The last step purges the package. The test took this reading after reinstall.
                pair=$(sed -nE 's/^config-at-reinstall: ([0-9a-f]{64} [0-9a-f]{64})$/\1/p' "$work/lifecycle.log")
            else
                pair=$(verify/loaded-config.sh)
            fi
            [[ "$pair" =~ ^([0-9a-f]{64})\ ([0-9a-f]{64})$ && "${BASH_REMATCH[1]}" == "${BASH_REMATCH[2]}" ]]
            seen=$({ printf '%s\n' "${pair%% *}"; sudo journalctl --quiet --no-pager -u tessd --since "@$began" -o cat |
                sed -nE 's/^tessd: face configuration sha256=([0-9a-f]{64})$/\1/p'; } | sort -u | paste -sd,)
            printf '%s %s %s\n' "$name" "$pair" "$seen" >>"$work/configurations.log"
            ;;
    esac
}

advisories() {
    cargo audit --json 2>"$work/advisory-diagnostics" || { cat "$work/advisory-diagnostics" >&2; return 1; }
}

input_digest() {
    local sum
    sum=$(sha256sum "$2") || return 1
    printf '%s  %s\n' "${sum%% *}" "$1"
}

case "${1:-}" in
prepare)
    [[ $# == 7 ]] || { echo "Usage: $0 prepare SESSIONS SCENES MODELS V0.6_DEB V0.7_DEB V0.8_DEB" >&2; exit 2; }
    sessions=$(realpath -e "$2"); scenes=$(realpath -e "$3"); models=$(realpath -e "$4")
    previous6=$(realpath -e "$5"); previous7=$(realpath -e "$6"); previous8=$(realpath -e "$7")
    [[ -d "$sessions" && -d "$scenes" && -d "$models" ]]
    [[ "$(dpkg-deb -f "$previous6" Version)" == 0.6.0 && "$(dpkg-deb -f "$previous7" Version)" == 0.7.1 &&
       "$(dpkg-deb -f "$previous8" Version)" == 0.8.0 ]]
    mkdir -p "$(dirname "$work")"
    mkdir "$work" || { echo 'A run for this commit and architecture already exists.' >&2; exit 1; }
    # Only this directory has to be private. dpkg-deb refuses to build from private ones.
    umask 022
    git clone -q --no-local --no-checkout "$PWD" "$work/source"
    cd "$work/source"
    git -c advice.detachedHead=false checkout -q --detach "$commit"
    unset CARGO_TARGET_DIR RUSTFLAGS CARGO_ENCODED_RUSTFLAGS DEB_BUILD_OPTIONS
    export SOURCE_DATE_EPOCH
    SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)
    checked format cargo fmt --all --check
    checked lint cargo clippy --locked --workspace --all-targets -- -D warnings
    checked tests cargo test --locked --workspace
    checked wire python3 -m unittest discover -s tests -p test_ui_wire.py
    checked receipts python3 -m unittest discover -s tests -p test_release_evidence.py
    checked materials python3 verify/materials.py
    checked advisories advisories
    checked fixtures python3 verify/fixture-digest.py "$sessions" "$scenes" "$models"
    checked abi python3 verify/abi.py . target/abi "$(rustc -vV | sed -n 's/^host: //p')" /usr/include
    checked lean verify/lean/run.sh
    checked kernel bash -c 'cd verify/lean && lake check'
    checked tla verify/tla/run.sh
    checked refinement verify/refinement/run.sh
    checked kani verify/kani.sh
    checked desktop verify/lockscreen.sh
    checked package tools/build-deb.sh
    cp -- "dist/$package" "$work/$package"
    dpkg-deb -x "$work/$package" "$work/payload"
    (cd "$work" && sha256sum "$package") >>"$record"
    checked upgrade-06 tests/upgrade.sh "$previous6" "$work/$package"
    checked upgrade-07 tests/upgrade.sh "$previous7" "$work/$package"
    checked upgrade-08 tests/upgrade.sh "$previous8" "$work/$package"
    checked session-07 tests/upgrade-session.sh "$previous7" "$work/$package" "$scenes" "$models"
    checked session-08 tests/upgrade-session.sh "$previous8" "$work/$package" "$scenes" "$models"
    sudo install -m 0644 "$work/payload/etc/tess/face.toml" /etc/tess/face.toml
    checked install sudo apt-get install -qy --reinstall "$work/$package"
    checked acceptance tests/e2e.sh
    checked face tests/face.sh "$sessions" "$models"
    checked camera tests/camera.sh "$sessions"
    checked lockscreen tests/lockscreen.sh "$scenes" "$models"
    checked app tests/app.sh "$scenes" "$models"
    python3 verify/fixture-digest.py "$sessions" "$scenes" "$models" | cmp "$work/fixtures.log" -
    # Restore the actual package defaults after the different fixture configurations.
    sudo install -m 0644 "$work/payload/etc/tess/face.toml" /etc/tess/face.toml
    sudo install -m 0644 "$work/payload/etc/pam.d/gdm-tess-face" /etc/pam.d/gdm-tess-face
    sudo systemctl restart tessd
    checked prepare-reboot tests/reboot.sh prepare
    { rustc -vV; cargo -V; cargo kani --version; cargo hax --version; cargo audit --version; node --version; java -version;
      (cd verify/lean && lake --version); (cd verify/refinement && lake --version); dpkg-architecture -qDEB_HOST_GNU_TYPE;
      dpkg-deb -f "$work/$package" Depends;
      sha256sum Cargo.lock rust-toolchain.toml deploy/face.toml.example deploy/models.sha256 verify/refinement/lake-manifest.json;
      input_digest "predecessor-0.6.deb" "$previous6"; input_digest "predecessor-0.7.deb" "$previous7";
      input_digest "predecessor-0.8.deb" "$previous8";
      input_digest tla2tools.jar "${TLA:-$HOME/tla}/tla2tools.jar";
      input_digest CommunityModules-deps.jar "${TLA:-$HOME/tla}/CommunityModules-deps.jar";
    } >"$work/tools.log" 2>&1
    (cd "$work" && sha256sum tools.log) >>"$record"
    cp "$boot" "$work/prepared"
    echo "Reboot the VM, then run $0 finish."
    ;;
finish)
    [[ $# == 1 && -f "$work/prepared" && ! -f "$work/complete" ]]
    ! cmp -s "$boot" "$work/prepared" || { echo 'The VM has not rebooted.' >&2; exit 1; }
    cd "$work/source"
    [[ "$(git rev-parse HEAD)" == "$commit" && -z "$(git status --porcelain)" ]]
    [[ "$(dpkg-query -W -f='${Version}' tess)" == "$version" ]]
    (cd "$work" && sha256sum -c checksums)
    # Compare the bytes the guest will exercise with the actual release candidate.
    checked payload python3 verify/installed.py "$work/payload"
    checked reboot tests/reboot.sh
    checked lifecycle tests/package-lifecycle.sh "$work/$package"
    (cd "$work" && sha256sum configurations.log) >>"$record"
    (cd "$work" && sha256sum -c checksums)
    out="$root/dist/verified/$commit/$arch"
    mkdir -p "$out"
    cp "$work/$package" "$work/checksums" "$work/"{tools,configurations,fixtures}.log "$out/"
    cp "$work/materials.log" "$out/materials.cdx.json"
    cp "$work/advisories.log" "$out/advisories.json"
    mkdir "$out/private"
    cp "$work/"*.log "$out/private/"
    printf 'source_commit=%s\nversion=%s\narchitecture=%s\n' "$commit" "$version" "$arch" >"$out/release.txt"
    (cd "$out" && sha256sum release.txt checksums tools.log configurations.log fixtures.log materials.cdx.json advisories.json "$package" >SHA256SUMS)
    python3 verify/receipt.py --private "$out" "$out/$package" "$commit"
    touch "$work/complete"
    echo "Checked release candidate: $out"
    ;;
*) echo "Usage: $0 prepare SESSIONS SCENES MODELS V0.6_DEB V0.7_DEB V0.8_DEB | finish" >&2; exit 2 ;;
esac
