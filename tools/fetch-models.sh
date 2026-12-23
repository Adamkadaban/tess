#!/usr/bin/env bash
# Download the face models tessd uses and verify their checksums.
#   sudo tools/fetch-models.sh /usr/share/tess/models
set -euo pipefail
DEST="${1:-/usr/share/tess/models}"
mkdir -p "$DEST"

fetch() {
  local name="$1" url="$2" sha="$3"
  local tmp
  tmp="$(mktemp)"
  curl -fsSL --retry 3 -o "$tmp" "$url"
  echo "$sha  $tmp" | sha256sum -c --quiet - || { rm -f "$tmp"; echo "checksum mismatch for $name" >&2; exit 1; }
  install -m 0644 "$tmp" "$DEST/$name"
  rm -f "$tmp"
  echo "installed $DEST/$name"
}

# YuNet face detector (OpenCV Zoo, MIT).
fetch yunet.onnx \
  https://huggingface.co/opencv/face_detection_yunet/resolve/main/face_detection_yunet_2023mar.onnx \
  8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4
# EdgeFace-S face recognizer (BSD-3-Clause), ONNX export by yakhyo/edgeface-onnx.
fetch edgeface_s.onnx \
  https://github.com/yakhyo/edgeface-onnx/releases/download/weights/edgeface_s_gamma_05.onnx \
  b850767cf791bda585600b5c4c7d7432b2f998ccd862caae34ef1afa967d2e54
# SFace face recognizer (OpenCV Zoo, Apache-2.0).
fetch sface.onnx \
  https://huggingface.co/opencv/face_recognition_sface/resolve/main/face_recognition_sface_2021dec.onnx \
  0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79
# FRIR near-infrared face recognizer (ModelScope iic/cv_manual_face-recognition_frir, MIT).
fetch frir.onnx \
  "https://modelscope.cn/api/v1/models/iic/cv_manual_face-recognition_frir/repo?Revision=master&FilePath=model.onnx" \
  5e53827c5f88bbae6ee963ea924e3cc670a2a8a719790d0a5f3b43a4a1ff5c36
# FLIR near-infrared anti-spoofing model (ModelScope iic/cv_manual_face-liveness_flir, MIT).
fetch flir.onnx \
  "https://modelscope.cn/api/v1/models/iic/cv_manual_face-liveness_flir/repo?Revision=master&FilePath=model.onnx" \
  df80cea7228b92562692e56aac965d35766c77399159798c552fb3c77b410c72
