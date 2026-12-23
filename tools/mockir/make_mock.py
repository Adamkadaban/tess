# /// script
# dependencies = ["numpy", "opencv-python-headless"]
# ///
"""Generate Brio-like IR camera sessions from the CBSR NIR face dataset (real active-NIR captures).

Each session is a directory of 340x340 8-bit PGM frames as a Logitech Brio IR node delivers them:
cold emitter-off frames first, the emitter warming up after roughly one second of streaming, then
lit frames with small head motion and independent sensor noise. Targets come from measurements on a
real Brio (cold frame mean ~1-10, lit frame mean ~90, emitter delta on the face ~150, 30 fps, warm
after ~30-39 frames).

Exposure is a property of the camera and distance, not of the scene: attack scenes reuse the gain a
real face would get at the same distance, so a near-IR-dark phone screen stays dark.

Attack sessions model what the IR sensor sees for common presentation attacks: an NIR-faithful
print held up to the camera, a phone screen (displays emit almost no near-IR), a visible-light dye
print (dye inks are nearly transparent in near-IR), and an empty scene.

Usage: uv run make_mock.py CBSR_DIR OUT_DIR [--seed N]
"""

import argparse
import json
import os

import cv2
import numpy as np

SIZE = 340
TEMPLATE_CENTER = (170.0, 150.0)


def load_truth(cbsr):
    rows = {}
    for name in ("gallery-groundtruth.txt", "probe-groundtruth.txt"):
        split = name.split("-")[0]
        with open(os.path.join(cbsr, name)) as f:
            for line in f:
                parts = line.strip().split(",")
                if len(parts) != 5:
                    continue
                fn, lx, ly, rx, ry = parts
                rows[fn] = dict(pid=int(fn.split("-")[0]), split=split,
                                eyes=((float(lx), float(ly)), (float(rx), float(ry))))
    return rows


def read_img(cbsr, fn):
    for sub in ("NIR_face_dataset/NIR_face_dataset", "NIR_face_dataset"):
        p = os.path.join(cbsr, sub, fn)
        if os.path.exists(p):
            return cv2.imread(p, cv2.IMREAD_GRAYSCALE)
    raise FileNotFoundError(fn)


def geometry(eyes, iod, roll_deg, dx, dy):
    (lx, ly), (rx, ry) = eyes
    src_iod = np.hypot(rx - lx, ry - ly)
    src_roll = np.degrees(np.arctan2(ry - ly, rx - lx))
    mid = ((lx + rx) / 2, (ly + ry) / 2)
    m = cv2.getRotationMatrix2D(mid, src_roll - roll_deg, iod / src_iod)
    m[0, 2] += TEMPLATE_CENTER[0] + dx - mid[0]
    m[1, 2] += TEMPLATE_CENTER[1] + dy - mid[1]
    return m


def warp(img, m, fill):
    return cv2.warpAffine(img.astype(np.float32), m, (SIZE, SIZE), flags=cv2.INTER_AREA,
                          borderMode=cv2.BORDER_CONSTANT, borderValue=float(fill))


def sensor(x, rng, blur):
    if blur > 0.05:
        x = cv2.GaussianBlur(x, (0, 0), blur)
    shot = rng.normal(0, 1, x.shape).astype(np.float32) * np.sqrt(np.maximum(x, 0) * 0.35)
    read = rng.normal(0, 1.6, x.shape).astype(np.float32)
    return np.clip(np.round(x + shot + read), 0, 255).astype(np.uint8)


def write_pgm(path, a):
    with open(path, "wb") as f:
        f.write(b"P5\n%d %d\n255\n" % (a.shape[1], a.shape[0]))
        f.write(a.tobytes())


class Look:
    """Per-session randomized capture conditions."""

    def __init__(self, rng, eyes):
        self.eyes = eyes
        self.iod = rng.uniform(36, 68)            # ~35-70 cm from a 340 px IR sensor
        self.roll = rng.uniform(-8, 8)
        self.dx, self.dy = rng.uniform(-25, 25), rng.uniform(-18, 18)
        self.face_level = rng.uniform(135, 185)    # lit face-region mean (real Brio: ~157 over a ~2 cold frame)
        self.room_level = rng.uniform(35, 110)     # emitter-lit surroundings (walls, shoulders, chair)
        self.ambient = rng.uniform(0.0, 0.05)      # near-IR ambient relative to the emitter
        self.blur = rng.uniform(0.0, 1.1)
        self.warm_frame = int(rng.integers(25, 39))
        self.frames = self.warm_frame + int(rng.integers(10, 17))

    def matrix(self, rng=None):
        if rng is None:
            return geometry(self.eyes, self.iod, self.roll, self.dx, self.dy)
        return geometry(self.eyes, self.iod * (1 + rng.uniform(-0.015, 0.015)), self.roll + rng.uniform(-1, 1),
                        self.dx + rng.uniform(-1.5, 1.5), self.dy + rng.uniform(-1.5, 1.5))


def face_gain(look, img):
    """Gain that puts a real face at this distance at the session's lit face brightness."""
    (lx, ly), (rx, ry) = look.eyes
    iod = np.hypot(rx - lx, ry - ly)
    cx, cy = (lx + rx) / 2, (ly + ry) / 2
    region = img[int(cy - 0.4 * iod):int(cy + 1.4 * iod), int(cx - 0.9 * iod):int(cx + 0.9 * iod)]
    return look.face_level / max(float(region.mean()), 1.0)


def room_field(rng, level):
    """Static, smooth, emitter-lit background. Added only where the scene itself is dark."""
    field = cv2.GaussianBlur(rng.normal(0, 1, (SIZE, SIZE)).astype(np.float32), (0, 0), 40)
    field = (field - field.min()) / max(float(field.max() - field.min()), 1e-6)
    return level * (0.6 + 0.8 * field)


def with_room(scene, room, face_level):
    dark = 1.0 - np.clip(scene / (0.45 * face_level), 0.0, 1.0)
    return scene + room * dark


def head_view(img, eyes, yaw, down=0.0):
    """The photographed head turned by yaw and tilted down, in degrees, by moving each pixel according
    to a rough face relief: an ellipsoid plus a nose. Good enough to exercise the turn check, not to measure it."""
    iod, cx, cy = face_box(eyes)
    h, w = img.shape
    ys, xs = np.mgrid[0:h, 0:w].astype(np.float32)
    x, y = (xs - cx) / iod, (ys - cy) / iod
    head = 1.35 * np.sqrt(np.clip(1 - (x / 1.25) ** 2 - ((y - 0.45) / 1.75) ** 2, 0, None))
    nose = 0.42 * np.exp(-((x / 0.17) ** 2) - ((y - 0.55) / 0.26) ** 2)
    depth = head - float(1.35 * np.sqrt(1 - (0.5 / 1.25) ** 2 - (0.45 / 1.75) ** 2)) + nose
    t, p = np.radians(yaw), np.radians(down)
    sx, sy = x.copy(), y.copy()
    for _ in range(12):  # invert x -> x cos + depth sin, which has no closed form
        d = cv2.remap(depth, (cx + sx * iod).astype(np.float32), (cy + sy * iod).astype(np.float32), cv2.INTER_LINEAR,
                      borderValue=0)
        sx = 0.5 * sx + 0.5 * (x - d * np.sin(t)) / np.cos(t)
        sy = 0.5 * sy + 0.5 * ((y - 0.45 - d * np.sin(p)) / np.cos(p) + 0.45)
    return cv2.remap(img, (cx + sx * iod).astype(np.float32), (cy + sy * iod).astype(np.float32), cv2.INTER_LINEAR,
                     borderValue=float(np.percentile(img, 5)))


def tilted(img, yaw, pitch, distance):
    """Exact pinhole view of a flat sheet turned by yaw and pitch, `distance` half-widths away."""
    h, w = img.shape
    a, b, f = np.radians(yaw), np.radians(pitch), distance * w / 2
    ry = np.array([[np.cos(a), 0, np.sin(a)], [0, 1, 0], [-np.sin(a), 0, np.cos(a)]])
    rx = np.array([[1, 0, 0], [0, np.cos(b), -np.sin(b)], [0, np.sin(b), np.cos(b)]])
    corners = np.array([[-w, -h, 0], [w, -h, 0], [w, h, 0], [-w, h, 0]]) / 2
    seen = corners @ (ry @ rx).T
    flat = seen[:, :2] * f / (seen[:, 2:] + f)
    centre = np.array([w / 2, h / 2])
    m = cv2.getPerspectiveTransform((corners[:, :2] + centre).astype(np.float32),
                                    (flat + centre).astype(np.float32))
    return cv2.warpPerspective(img, m, (w, h), borderValue=4.0)


def render_motion(out, look, rng, view, gain, meta, still=20, moving=60):
    """Warm up, face the camera for `still` frames, then play view(0..1) back and forth."""
    look.frames = look.warm_frame + still + moving

    class Clock:
        k = -1

    def base(m):
        Clock.k += 1
        t = max(Clock.k - look.warm_frame - still, 0) / moving
        return warp(view(np.sin(np.pi * t)), m, 4.0)

    render_session(out, look, rng, base, gain, meta)


def render_poses(out, look, rng, img, eyes, gain, meta):
    """Someone setting up their face: straight ahead, then left, right, up and down, and back each time."""
    ease = np.concatenate([np.linspace(0, 1, 10), np.ones(16), np.linspace(1, 0, 10)])
    turns = [(22, 0), (-22, 0), (0, -22), (0, 22)]
    plan = [(0, 0)] * 24 + [(yaw * t, down * t) for yaw, down in turns for t in ease] + [(0, 0)] * 24
    look.frames = look.warm_frame + len(plan)
    k = iter([(0, 0)] * look.warm_frame + plan)
    render_session(out, look, rng, lambda m: warp(head_view(img, eyes, *next(k)), m, 4.0), gain, meta)


def render_session(out, look, rng, base, gain, meta):
    os.makedirs(out, exist_ok=True)
    room = room_field(rng, look.room_level)
    for k in range(look.frames):
        scene = with_room(base(look.matrix(rng)) * gain, room, look.face_level)
        if k < look.warm_frame:
            level = look.ambient
        elif k < look.warm_frame + 2:
            level = look.ambient + (1 - look.ambient) * (k - look.warm_frame + 1) / 3
        else:
            level = 1.0
        write_pgm(os.path.join(out, f"{k:04d}.pgm"), sensor(scene * level, rng, look.blur))
    meta = dict(meta, warm_frame=look.warm_frame, frames=look.frames, iod=look.iod, face_level=look.face_level,
                room_level=look.room_level,
                ambient=look.ambient, blur=look.blur, gain=float(gain))
    with open(os.path.join(out, "meta.json"), "w") as f:
        json.dump(meta, f)


def render_enroll(out, segments, rng, meta):
    """One enrollment stream: warm-up, then several gallery images as the person shifts slightly."""
    os.makedirs(out, exist_ok=True)
    looks = [(Look(rng, eyes), img) for img, eyes in segments]
    first, _ = looks[0]
    room = room_field(rng, first.room_level)
    k = 0
    for j, (look, img) in enumerate(looks):
        look.face_level, look.ambient, look.blur = first.face_level, first.ambient, first.blur
        gain = face_gain(look, img)
        # Long enough for tess to notice where the head points and to average a few frames.
        n = first.warm_frame + 14 if j == 0 else 14
        for i in range(n):
            scene = with_room(face_base(img)(look.matrix(rng)) * gain, room, first.face_level)
            if j == 0 and i < first.warm_frame:
                level = first.ambient
            elif j == 0 and i < first.warm_frame + 2:
                level = first.ambient + (1 - first.ambient) * (i - first.warm_frame + 1) / 3
            else:
                level = 1.0
            write_pgm(os.path.join(out, f"{k:04d}.pgm"), sensor(scene * level, rng, first.blur))
            k += 1
    with open(os.path.join(out, "meta.json"), "w") as f:
        json.dump(dict(meta, warm_frame=first.warm_frame, frames=k), f)


def face_base(img):
    bg = float(np.percentile(img, 5))
    return lambda m: warp(img, m, bg)


def face_box(eyes):
    (lx, ly), (rx, ry) = eyes
    iod = np.hypot(rx - lx, ry - ly)
    return iod, (lx + rx) / 2, (ly + ry) / 2


def print_base(img, eyes, rng, nir_faithful, raw=False):
    """A photo on paper: flat (shading baked in), reduced dynamic range, bright paper margin."""
    iod, cx, cy = face_box(eyes)
    h, w = img.shape
    paper_level = rng.uniform(150, 210)
    content = img.astype(np.float32)
    if nir_faithful:
        content = 0.62 * content + 0.38 * paper_level * (content.mean() / 128)
    else:
        content = paper_level - 0.12 * (paper_level - content)  # dye inks nearly vanish in NIR
    texture = cv2.GaussianBlur(rng.normal(0, 5, img.shape).astype(np.float32), (0, 0), 0.7)
    plane = np.tile(np.linspace(rng.uniform(0.85, 1.0), rng.uniform(0.85, 1.0), w, dtype=np.float32), (h, 1))
    sheet = np.zeros((h, w), np.float32)
    sheet[max(int(cy - 1.5 * iod), 0):min(int(cy + 2.6 * iod), h), max(int(cx - 1.6 * iod), 0):min(int(cx + 1.6 * iod), w)] = 1
    photo = np.zeros((h, w), np.float32)
    photo[max(int(cy - 1.0 * iod), 0):min(int(cy + 2.1 * iod), h), max(int(cx - 1.15 * iod), 0):min(int(cx + 1.15 * iod), w)] = 1
    composite = np.where(photo > 0, content + texture, paper_level + texture) * plane * sheet + 4.0 * (1 - sheet)
    if raw:
        return composite
    return lambda m: warp(composite, m, 4.0)


def screen_base(img, eyes, rng):
    """A phone screen: near-IR dark, faint leakage of the image, one specular emitter reflection."""
    iod, cx, cy = face_box(eyes)
    h, w = img.shape
    scene = np.full((h, w), 3.0, dtype=np.float32)
    region = (slice(max(int(cy - 1.8 * iod), 0), min(int(cy + 2.6 * iod), h)),
              slice(max(int(cx - 1.3 * iod), 0), min(int(cx + 1.3 * iod), w)))
    scene[region] = 12.0 + rng.uniform(0.02, 0.06) * img[region].astype(np.float32)
    spot = np.zeros_like(scene)
    cv2.circle(spot, (int(cx + rng.uniform(-0.6, 0.6) * iod), int(cy + rng.uniform(-1, 1) * iod)), int(0.25 * iod), 255.0, -1)
    scene = np.maximum(scene, cv2.GaussianBlur(spot, (0, 0), 0.12 * iod) * 4)
    return lambda m: warp(scene, m, 3.0)


def empty_base(rng):
    wall = cv2.GaussianBlur(rng.normal(18, 6, (640, 480)).astype(np.float32), (0, 0), 25)
    return lambda m: warp(wall, m, 14.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cbsr")
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--max-pid", type=int, default=10**6)
    ap.add_argument("--motion", type=int, nargs="*", default=[150, 151],
                    help="people to also render setting up their face, turning their head, and as a tilted print")
    ap.add_argument("--motion-only", action="store_true", help="render nothing else")
    args = ap.parse_args()
    rng = np.random.default_rng(args.seed)
    truth = load_truth(args.cbsr)
    by_pid = {}
    for fn, r in truth.items():
        by_pid.setdefault(r["pid"], {"gallery": [], "probe": []})[r["split"]].append(fn)

    raw_dir = os.path.join(args.out, "raw")
    for fn, r in (truth.items() if not os.path.isdir(raw_dir) else []):
        d = os.path.join(raw_dir, f"{r['pid']:04d}")
        os.makedirs(d, exist_ok=True)
        write_pgm(os.path.join(d, f"{r['split']}-{fn[:-4]}.pgm"), read_img(args.cbsr, fn))

    sess = os.path.join(args.out, "sessions")
    for pid, sets in sorted(by_pid.items()):
        if pid > args.max_pid or args.motion_only:
            continue
        gallery = sorted(sets["gallery"])[:6]
        render_enroll(os.path.join(sess, "enroll", f"{pid:04d}"),
                      [(read_img(args.cbsr, fn), truth[fn]["eyes"]) for fn in gallery], rng,
                      dict(kind="enroll", pid=pid, source=gallery))
        plain = [f for f in sorted(sets["probe"]) if not f.endswith("-g.bmp")]
        glasses = [f for f in sorted(sets["probe"]) if f.endswith("-g.bmp")]
        probes = (plain[:3] + glasses[:3] + plain[3:] + glasses[3:])[:6]
        for i, fn in enumerate(probes):
            img = read_img(args.cbsr, fn)
            look = Look(rng, truth[fn]["eyes"])
            render_session(os.path.join(sess, "genuine", f"{pid:04d}-{i:02d}"), look, rng, face_base(img),
                           face_gain(look, img), dict(kind="genuine", pid=pid, source=fn))
        fn = sorted(sets["probe"])[0]
        img, eyes = read_img(args.cbsr, fn), truth[fn]["eyes"]
        for kind, base in (("print_nir", print_base(img, eyes, rng, True)),
                           ("print_dye", print_base(img, eyes, rng, False)),
                           ("screen", screen_base(img, eyes, rng))):
            look = Look(rng, eyes)
            look.roll = rng.uniform(-4, 4)
            render_session(os.path.join(sess, kind, f"{pid:04d}"), look, rng, base, face_gain(look, img),
                           dict(kind=kind, pid=pid, source=fn))
    for pid in args.motion:
        fn = sorted(by_pid[pid]["probe"])[0]
        img, eyes = read_img(args.cbsr, fn), truth[fn]["eyes"]
        look = Look(rng, eyes)
        look.roll, look.blur = 0.0, min(look.blur, 0.6)
        render_poses(os.path.join(sess, "poses", f"{pid:04d}"), look, rng, img, eyes, face_gain(look, img),
                     dict(kind="poses", pid=pid, source=fn))
        side = rng.choice([-1, 1])
        for kind in ("turn", "print_tilt"):
            look = Look(rng, eyes)
            look.roll, look.blur = 0.0, min(look.blur, 0.6)
            if kind == "turn":
                def view(t):
                    return head_view(img, eyes, side * 34 * t)
            else:
                sheet = print_base(img, eyes, rng, True, raw=True)
                # The most favourable print: no paper margin for the surround check to notice.
                sheet = np.where(sheet > 4.0, img.astype(np.float32), 4.0).astype(np.float32)
                pitch, distance = rng.uniform(-50, 50), rng.uniform(5, 10)

                def view(t):
                    return tilted(sheet, side * 60 * t, pitch * t, distance)
            render_motion(os.path.join(sess, kind, f"{pid:04d}"), look, rng, view,
                          face_gain(look, img), dict(kind=kind, pid=pid, source=fn))
    if args.motion_only:
        return
    for i in range(40):
        look = Look(rng, ((200.0, 300.0), (280.0, 300.0)))
        look.room_level = 0.0
        render_session(os.path.join(sess, "empty", f"{i:04d}"), look, rng, empty_base(rng), 1.0,
                       dict(kind="empty", pid=0, source=None))
    print(f"wrote raw images and sessions for {len(by_pid)} identities")


if __name__ == "__main__":
    main()
