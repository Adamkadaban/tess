# Face evaluation

How the face pipeline was chosen and calibrated without a physical camera, and how well it works.
All numbers come from `face-eval` running the exact code that ships, on an Azure VM.

## Data

**Real near-infrared faces.** The [CBSR NIR Face Dataset](https://huggingface.co/datasets/EricJaebeom/CBSR-NIR-Face)
(MIT-labelled mirror): 3,940 images of 197 people taken with an active 850 nm illuminator, the
same imaging principle as a Windows Hello camera. 8 gallery and 12 probe images per person, some
with glasses.

**Brio-like camera sessions** (`tools/mockir/make_mock.py`). Each real NIR image is re-rendered as
the frame stream a Logitech Brio IR node produces: 340x340 8-bit frames at 30 fps, dark frames
while the emitter warms up, then lit frames with small head motion, varied distance, roll,
framing, blur, ambient light, a dim emitter-lit room behind the person, and shot plus read noise.
Exposure is a property of the camera and distance, so attack scenes reuse the gain a real face would
get at the same distance.

The renderer was checked against measurements taken on a real Brio in the previous project:

- cold (emitter-off) frame mean: mock 2.0, real about 1
- lit frame mean: mock 84, real about 91
- frames until the emitter is on: mock 32 (26 to 38), real 30 to 39
- face brightness rise when the emitter turns on: mock 163, real about 157
- phone screen detected as a face: mock 0%, real 0 of 9
- glossy visible-light photo detected as a face: mock 0%, real 0 of 15

The first version of the renderer normalized whole-frame brightness instead of face brightness. That
over-exposed faces (rise of 236) and YuNet then found faces in only 38% of frames. The check above
caught it; exposure is now set from the face region.

**Attacks per person:** a print of a near-infrared photo (the strongest 2-D attack: reduced dynamic
range, paper texture, bright paper margin), a visible-light dye-ink print (nearly blank in
near-infrared), a phone screen (emits almost no near-infrared), plus 40 empty scenes.

**Split.** Identities 1 to 98 were used for every choice and threshold. Identities 99 to 197 were
only used once, for the final numbers below.

## Recognizer choice

Each candidate, with YuNet detection and 5-point alignment, on the real NIR images. Gallery of 8
images per person, every probe compared with every gallery. Threshold chosen for a false-accept
rate of 1e-4 on identities 1 to 98, then measured on identities 99 to 197.

- **EdgeFace-S** (BSD-3, 15 MB): accepts 99.68% of genuine probes, false-accept 1.6e-5, EER 0.08%
- FRIR (MIT, trained on NIR, 13 MB): 99.76% genuine, false-accept 1.2e-4, EER 0.24%
- EdgeFace-XS (BSD-3, 7 MB): 99.60% genuine, false-accept 1.9e-4, EER 0.24%
- SFace (Apache-2.0, the previous project's model): 99.68% genuine, false-accept 6.1e-4, EER 0.32%

Detection rate was 100% for all. EdgeFace-S is the default. FRIR is a good alternative.

## Full sign-in sessions

Enrollment from one session per person (several gallery images as the person shifts slightly).
Verification needs at least 3 good frames and decides on the median similarity, stopping early.
Deadline 4 seconds. Threshold **0.66**, chosen from the score distributions: replaying a fixed
5-frame median, the calibration split needed 0.633 and the held-out split 0.654 for a false-accept
rate of 1e-4.

Held-out identities 99 to 197 at the shipped threshold 0.66:

- enrollments that succeeded: 104 of 104
- genuine attempts accepted on the first try: **96.2%**
- time to accept, including about 1 second of emitter warm-up: median 1.17 s
- impostor attempts accepted: **5 of 24,960 (2.0e-4)**
- phone screen, dye print, empty scene accepted: **0%**
- near-infrared print of the user accepted: **10.6%** per attempt

The live impostor rate is about twice the replayed estimate because verification may accept after
3, 4, or 5 frames, which gives an impostor more than one chance per attempt. It is far from Windows
Hello's published target of 1 in 100,000, which assumes certified sensors and multi-sample
enrollment on the real device. With the 5-attempt limit, an impostor's chance per PIN sign-in is
about 1 in 1,000.

At threshold 0.63 the same split gave 97.0% genuine, 4.5e-4 impostor, 8.9% NIR print. On the
calibration identities: 96.5% genuine, 1.5e-4 impostor, 23% NIR print.

## Presentation-attack detection, honestly

- The bright-surround check (paper reflects near-infrared strongly, a real head sits in front of a
  dimmer background) cut NIR-print acceptance from 55% to 23% on the calibration split without
  rejecting any more genuine users. Most remaining prints are rejected as over-exposed.
- The FLIR NIR anti-spoofing model (MIT) scored synthetic prints and real faces both near 1.0. The
  synthetic print is a real NIR face with reduced contrast and lacks the print artifacts FLIR was
  trained on, so this says nothing about FLIR on real prints. It stays enabled; it never rejected a
  genuine frame (1st percentile 0.98 against a 0.5 threshold).
- Not modelled, so not measured: 3-D masks, cut-out prints held against a dark background,
  head-motion parallax.

Face is therefore restricted to re-authentication after a PIN or password sign-in, never releases
the keyring secret, and stops after 5 consecutive failures. See `docs/threat-model.md`.

## Before trusting it on real hardware

The capture path for a real camera (`v4l2:auto`) is ported from code validated on a Brio, but it has
not been exercised with this pipeline. When the camera is connected: enroll, then run several days
of normal sign-ins, and collect a few real print attempts to re-check the surround threshold.

## Reproducing

On a test machine (not a personal laptop), with `uv` installed:

    uv run tools/mockir/make_mock.py CBSR_DIR mock
    face-eval stats    --detector yunet.onnx --mock mock
    face-eval recog    --detector yunet.onnx --recognizer edgeface_s.onnx --norm symmetric --raw mock/raw
    face-eval sessions --config eval.toml --mock mock --max-pid 98 --far-templates 40
    face-eval sessions --config eval.toml --mock mock --min-pid 98 --far-templates 40 --threshold 0.66
    face-eval pad-stats --config eval.toml --mock mock
