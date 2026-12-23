#!/usr/bin/env bash
# Try face unlock with your own infrared camera, without installing tess. Run it yourself: it switches
# the camera on. Touches no TPM, PAM, or keyring, and saves scores and timings but no pictures.
#   tools/camera-test.sh               in a window (needs GTK 4 and libadwaita for Python)
#   tools/camera-test.sh --terminal    in the terminal
set -euo pipefail
cd "$(dirname "$0")/.."
command -v cargo >/dev/null || PATH="$HOME/.cargo/bin:$PATH"
for m in yunet edgeface_s sface frir flir; do
  [[ -f "models/$m.onnx" ]] || { ./tools/fetch-models.sh models; break; }
done
echo "Building (a few minutes the first time)..."
cargo build --quiet --release -p tess-face --bin face-live
mkdir -p camera-tests
sed "s|/usr/share/tess/models|$PWD/models|" deploy/face.toml.example > camera-tests/face.toml
args=(target/release/face-live "${TESS_CAMERA_CONFIG:-camera-tests/face.toml}" "camera-tests/$(date +%Y-%m-%d_%H-%M-%S).json")
if [[ "${1:-}" != --terminal ]]; then
  if /usr/bin/python3 -c 'import gi
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk
assert Gtk.init_check() and (Adw.MAJOR_VERSION, Adw.MINOR_VERSION) >= (1, 6)' 2>/dev/null; then
    exec /usr/bin/python3 tools/face-window.py "${args[@]}"
  fi
  echo "No display, GTK 4, or libadwaita 1.6 for Python, so using the terminal."
fi
exec "${args[@]}"
