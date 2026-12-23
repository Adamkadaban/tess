# Face evaluation

How the face pipeline was chosen and calibrated without a physical camera, and how well it works.
All numbers come from `face-eval` running the code that ships, unless a section says otherwise.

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

**A mislabelled pair.** Identities 19 and 101 are almost certainly one volunteer photographed on two
occasions: every model matches them as strongly as it matches a person to themselves, and the
pictures agree. They are left out of the stranger counts below. If they are twins after all, tess
cannot tell them apart (98 of 108 attempts accepted), as Windows Hello also warns about twins.

## How a face is compared

1. Five usable frames in a row are aligned and averaged into one picture. Averaging removes most of
   the sensor noise: with everything else equal it raised first-try acceptance from 92.7% to 97.1%.
2. Three recognizers embed that picture: EdgeFace-S (BSD-3), SFace (Apache-2.0) and FRIR (MIT,
   trained on near-infrared).
3. Each similarity is expressed as standard deviations above what strangers score, and the three are
   averaged. The models are fooled by different people, so this separates people better than any
   single model or than requiring each model to agree.
4. The score must reach **3.7**. There is one comparison per attempt. The first version compared
   after 3, 4 and 5 frames, which gave an impostor several chances.

## Strangers and the right person

The model constants and the threshold were fixed on one rendering of the data (230,484 stranger
attempts, highest stranger score 3.46). Then nine new renderings, with different photos, distances,
noise and head motion, were scored once:

- strangers accepted: **0 of 2,071,236** (highest score 3.66)
- the right person accepted on the first try: **95.5%**, about 1.2 seconds after the camera starts
- enrollments that failed: 1 of 197 people

The previous version (EdgeFace-S alone at 0.66) accepted 2.0e-4, so it would have let in about 400.

Microsoft requires a false accept rate below 1 in 100,000 and a true accept rate above 95% for
Windows Hello face, and suggests 2.5 million comparisons to claim the former with 96% confidence.
These results are consistent with that bar, with three limits that matter:

- The two million attempts come from 197 people, so they are not independent. What is really tested
  is about 19,300 pairs of people, none of whom could pass as each other.
- The people are mostly from one region and one age group. False accepts are more common between
  people who look alike, including close relatives.
- Nearly every person was photographed in one sitting. Day-to-day change will lower the 95.5%.

A different threshold trades one for the other (same nine renderings): 3.5 gives 5 strangers and
96.4%; 3.9 gives none and 94.4%.

## Pictures instead of a person

Rejected in every session, because no face is found: phone screens, ordinary photo prints, an empty
chair. A print made from a **near-infrared** photo is the hard case. It passes the single-view checks
in roughly 1 session in 10 (17 of 196).

**Head turn** (`liveness = "turn"`, the default). After recognizing you, tess asks for a slight head
turn. A nose sticks out, so it moves sideways against the eyes and mouth; on a print it cannot. The
face must stay in view and stay the same person throughout, so a print cannot be swapped for a head.

The study used to choose the limits tilts real near-infrared photos through exact perspective and
runs the same landmark detector on every frame:

- A naive rule (the nose moved enough) let 25% of tilting attempts through, because the detector
  expects real faces and misplaces points on steeply tilted prints.
- Also limiting how squashed the face may look, in any direction, and requiring the turn to be held
  for a sixth of a second: `face-eval verify` accepted 1 of 197 two-second sweeps with the most
  favourable print (full contrast, no paper margin).
- 168 of 197 (85%) simulated head turns out to 34 degrees and back were accepted. Not turning far
  enough counts as a failed attempt, since otherwise a print could be tried at any number of angles.

What this does **not** settle:

- 62 of those 197 prints looked deep in at least one single frame. Someone who finds that angle and
  holds the print still could pass. This needs an infrared photo of you, a printer whose ink is dark
  in infrared, and at most five tries.
- A print bent around a curve as tight as a head passes the turn check far more often: about 40% of
  sweeps in a coarser study with nearly the same limits.
- Masks are not modelled at all.
- The simulated head turn uses a rough relief of a face. How often real people pass is unknown.

The FLIR anti-spoofing model stays enabled but scores synthetic prints and real faces alike, so
nothing here shows that it helps.

## The camera

tess enrolls a camera together with the face and refuses any other, so a USB device that plays back
an infrared recording is not trusted just because it is plugged in. Only USB cameras on the kernel's
`uvcvideo` driver are accepted, which rules out virtual ones. `tests/camera.sh` checks this with an
infrared USB webcam implemented in software (`tools/mockir/usbcam.py`): the capture code and the
kernel driver are the real ones. The identity is the USB vendor, product and serial number, which a
custom device can copy once someone has read them from your camera. A camera without a serial number
is identified by the USB port it is plugged into instead, so another of the same model in that port is
accepted. The Logitech Brio has a serial number.

## Before trusting it on real hardware

No real camera has been used with this version. When one is connected: enroll with and without
glasses, use it for several days, and try real infrared prints against it. Checking that the face
also looks like skin to the ordinary color camera would catch grey infrared prints and is worth
adding then; Microsoft added a color camera requirement for the same reason.

## Reproducing

With `uv` installed. This part touches no TPM, camera, or PAM, so any machine will do. Fill in the
paths in a copy of `deploy/face.toml.example`.

    uv run tools/mockir/make_mock.py CBSR_DIR mock
    face-eval sessions --config eval.toml --mock mock --dump scores.csv
    face-eval verify   --config eval.toml --mock mock --kind turn        # or print_tilt
    face-eval recog    --detector yunet.onnx --recognizer edgeface_s.onnx --norm symmetric --raw mock/raw
