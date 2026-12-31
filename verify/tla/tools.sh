#!/usr/bin/env bash
# Puts tla2tools.jar and CommunityModules-deps.jar into a directory. Needs git, curl, ant and a JDK.
#   verify/tla/tools.sh DIR
# TLA+ replaces its download of 1.8.0 with each change, and 1.7.4 is too old for these modules. A commit stays what it is.
set -euo pipefail
COMMIT=52a6ba2d8259ab43c365cc525d4f36e4da2986c9
MODULES=202612160103
DIR=$(realpath -m "${1:?directory}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$DIR"

git init -q "$work"
cd "$work"
git sparse-checkout set tlatools/org.lamport.tlatools
git fetch -q --depth 1 --filter=blob:none https://github.com/tlaplus/tlaplus "$COMMIT"
git -c advice.detachedHead=false checkout -q FETCH_HEAD
[[ "$(git rev-parse HEAD)" == "$COMMIT" ]]
# The package also has their test classes.
(cd tlatools/org.lamport.tlatools && ant -q -f customBuild.xml compile compile-test dist) >build.log 2>&1 ||
    { tail -30 build.log >&2; exit 1; }
curl -fsSL --retry 3 "https://github.com/tlaplus/CommunityModules/releases/download/$MODULES/CommunityModules-deps.jar" -o modules.jar
echo '60d010f11a2711cd9848d52add7cee0493e235e6b67f00b078c594626cf48eb8  modules.jar' | sha256sum -c --quiet
mv modules.jar "$DIR/CommunityModules-deps.jar"
mv tlatools/org.lamport.tlatools/dist/tla2tools.jar "$DIR/"
