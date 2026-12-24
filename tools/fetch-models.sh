#!/usr/bin/env bash
# Download the face models tessd uses and verify their checksums. Tess runs this when face is set up.
# docs/models.md says where they come from and what their licenses allow.
#   sudo tools/fetch-models.sh [DIR]      default: /usr/share/tess/models
set -euo pipefail
umask 022
# The Tess app may run this as root without asking anyone, but only for the usual place.
[[ -z "${PKEXEC_UID:-}" ]] || set --
DEST="${1:-/usr/share/tess/models}"
mkdir -p "$DEST"

# Root only writes the files. Talking to other computers does not need it.
download=(curl)
[[ "$EUID" != 0 ]] || download=(setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs curl)

fetch() {
  local name="$1" url="$2" sha="$3"
  local tmp
  echo "$sha  $DEST/$name" | sha256sum -c --status - 2>/dev/null && return
  # Next to its destination, so that it appears there complete or not at all.
  tmp="$(mktemp "$DEST/.download.XXXXXX")"
  "${download[@]}" -fsSL --retry 3 --connect-timeout 20 --speed-limit 1000 --speed-time 30 "$url" | cat > "$tmp" || { rm -f "$tmp"; echo "could not download $name" >&2; exit 1; }
  echo "$sha  $tmp" | sha256sum -c --quiet - || { rm -f "$tmp"; echo "checksum mismatch for $name" >&2; exit 1; }
  chmod 0644 "$tmp"
  mv "$tmp" "$DEST/$name"
  echo "installed $DEST/$name"
}

# YuNet face detector (OpenCV Zoo, MIT).
fetch yunet.onnx \
  https://huggingface.co/opencv/face_detection_yunet/resolve/3cc26e7f1014a5ee5d74a42acee58bafc9d0a310/face_detection_yunet_2023mar.onnx \
  8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4
# EdgeFace-S face recognizer (weights CC BY-NC-SA 4.0), ONNX export by yakhyo/edgeface-onnx.
fetch edgeface_s.onnx \
  https://github.com/yakhyo/edgeface-onnx/releases/download/weights/edgeface_s_gamma_05.onnx \
  b850767cf791bda585600b5c4c7d7432b2f998ccd862caae34ef1afa967d2e54
# SFace face recognizer (OpenCV Zoo, Apache-2.0).
fetch sface.onnx \
  https://huggingface.co/opencv/face_recognition_sface/resolve/3d7082438a6e4551e840c9b2bb60b71e8da4b524/face_recognition_sface_2021dec.onnx \
  0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79
# FRIR near-infrared face recognizer (ModelScope iic/cv_manual_face-recognition_frir, MIT).
fetch frir.onnx \
  "https://modelscope.cn/api/v1/models/iic/cv_manual_face-recognition_frir/repo?Revision=dd577bf1422a91b5adf268012a99ae87cf159004&FilePath=model.onnx" \
  5e53827c5f88bbae6ee963ea924e3cc670a2a8a719790d0a5f3b43a4a1ff5c36
# FLIR near-infrared anti-spoofing model (ModelScope iic/cv_manual_face-liveness_flir, MIT).
fetch flir.onnx \
  "https://modelscope.cn/api/v1/models/iic/cv_manual_face-liveness_flir/repo?Revision=2553744d053a9b2046421e1e7b7e9acac18cace6&FilePath=model.onnx" \
  df80cea7228b92562692e56aac965d35766c77399159798c552fb3c77b410c72
