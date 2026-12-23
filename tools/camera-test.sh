#!/usr/bin/env bash
# Try face unlock with your own infrared camera, without installing tess. Run it yourself: it switches
# the camera on. Touches no TPM, PAM, or keyring, and saves scores and timings but no pictures.
#   tools/camera-test.sh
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
exec target/release/face-live "${TESS_CAMERA_CONFIG:-camera-tests/face.toml}" \
  "camera-tests/$(date +%Y-%m-%d_%H-%M-%S).json"
