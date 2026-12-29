#!/usr/bin/env python3
"""Give recorded infrared sessions a color sensor.

    color.py PHOTO SESSION_DIR KIND [--at X,Y] [--width W] [--enrolled SESSION_DIR]

Writes SESSION_DIR/color/NNNN.ppm: 640x480 pictures of the face in PHOTO, as a webcam would take them
while its exposure settles. KIND is what is in front of the camera:

    live     the person
    print    a gray picture, as an infrared print looks to the eye
    tinted   the same, printed in a skin tone
    dark     the person in a dark room, or a covered lens

--at and --width are for a face as far away as in the enrollment. With --enrolled, they follow the infrared
face in this session, as with two sensors side by side. Without it, tess finds no face there in color.

Needs opencv-python-headless and numpy, and the YuNet model in models/.
"""
import argparse
import os

import cv2
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))

ap = argparse.ArgumentParser()
ap.add_argument("photo")
ap.add_argument("session")
ap.add_argument("kind", choices=("live", "print", "tinted", "dark"))
ap.add_argument("--at", default="320,230", help="centre of the face")
ap.add_argument("--width", type=float, default=110)
ap.add_argument("--enrolled", help="the infrared session of the enrollment")
ap.add_argument("--model", default=os.path.join(HERE, "../../models/yunet.onnx"))
ap.add_argument("--seed", type=int, default=0)
a = ap.parse_args()
rng = np.random.default_rng(a.seed)



def infrared_face(session):
    for name in sorted(f for f in os.listdir(session) if f.endswith(".pgm")):
        frame = cv2.imread(os.path.join(session, name))
        found = cv2.FaceDetectorYN.create(a.model, "", (frame.shape[1], frame.shape[0]), 0.8).detect(frame)[1]
        if found is not None:
            x, y, w, h = max(found, key=lambda f: f[2])[:4]
            return x + w / 2, y + h / 2, w
    raise SystemExit(f"no face in {session}")


photo = cv2.imread(a.photo)
det = cv2.FaceDetectorYN.create(a.model, "", (photo.shape[1], photo.shape[0]), 0.8)
faces = det.detect(photo)[1]
if faces is None:
    raise SystemExit("no face in the photo")
x, y, w, h = max(faces, key=lambda f: f[2])[:4]
cx, cy = (float(v) for v in a.at.split(","))
if a.enrolled:
    (ex, ey, ew), (ix, iy, iw) = infrared_face(a.enrolled), infrared_face(a.session)
    scale = a.width / ew
    cx, cy, a.width = float(cx + (ix - ex) * scale), float(cy + (iy - ey) * scale), float(iw * scale)
k = a.width / w
m = np.float32([[k, 0, cx - k * (x + w / 2)], [0, k, cy - k * (y + h / 2)]])
room = np.full((480, 640, 3), (70, 80, 88), np.float32) + np.linspace(-15, 25, 640, dtype=np.float32)[None, :, None]
inside = cv2.warpAffine(np.ones(photo.shape[:2], np.float32), m, (640, 480))[..., None]
scene = room * (1 - inside) + cv2.warpAffine(photo.astype(np.float32), m, (640, 480), flags=cv2.INTER_AREA) * inside
if a.kind in ("print", "tinted"):
    gray = scene @ np.float32([0.114, 0.587, 0.299])
    tint = np.float32([0.66, 0.8, 1.0]) if a.kind == "tinted" else np.float32([0.97, 1.0, 1.0])
    scene = scene * (1 - inside) + gray[..., None] * tint * inside

out = os.path.join(a.session, "color")
os.makedirs(out, exist_ok=True)
for i in range(40):
    exposure = 0.03 if a.kind == "dark" else min(1.0, 0.35 + 0.2 * i)
    moved = cv2.warpAffine(scene, np.float32([[1, 0, rng.normal(0, 0.6)], [0, 1, rng.normal(0, 0.6)]]), (640, 480),
                           borderMode=cv2.BORDER_REPLICATE)
    frame = np.clip(moved * exposure + rng.normal(0, 2.0, moved.shape), 0, 255).astype(np.uint8)
    # Webcams send one color value for every two pixels.
    ycc = cv2.cvtColor(frame, cv2.COLOR_BGR2YCrCb)
    ycc[:, 1::2, 1:] = ycc[:, ::2, 1:]
    cv2.imwrite(os.path.join(out, f"{i:04d}.ppm"), cv2.cvtColor(ycc, cv2.COLOR_YCrCb2BGR))
