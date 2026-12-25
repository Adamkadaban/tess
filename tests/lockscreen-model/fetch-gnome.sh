#!/usr/bin/env bash
# Downloads the parts of GNOME Shell 48.7 that the tests run. They are under the GPL, so they are not in this repository.
#   tests/lockscreen-model/fetch-gnome.sh [DIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DIR="${1:-$HERE/../../target/gnome-shell-48.7/js}"
URL=https://gitlab.gnome.org/GNOME/gnome-shell/-/raw/48.7/js

mkdir -p "$DIR"; cd "$DIR"
sha256sum --check --quiet "$HERE/gnome-shell-48.7.sha256" 2>/dev/null && exit 0
while read -r _ file; do
  mkdir -p "$(dirname "$file")"
  curl -fsSL --retry 3 "$URL/$file" -o "$file"
done < "$HERE/gnome-shell-48.7.sha256"
sha256sum --check --quiet "$HERE/gnome-shell-48.7.sha256"
