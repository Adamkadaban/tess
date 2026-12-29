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
cannot tell them apart (11 of 12 attempts accepted in the last rendering), as Windows Hello also warns
about twins. `face-eval sessions` counts them separately.

These measurements are for the modes and recordings described here. They are not new accuracy measurements for
the 0.8 defaults, or a guarantee for another camera or population.

## How a face is compared

1. Five usable frames in a row are aligned and averaged into one picture. Averaging removes most of
   the sensor noise: with everything else equal it raised first-try acceptance from 92.7% to 97.1%.
2. Three recognizers embed that picture: EdgeFace-S (BSD-3), SFace (Apache-2.0) and FRIR (MIT,
   trained on near-infrared).
3. Each similarity is expressed as standard deviations above what strangers score, and the three are
   averaged. The models are fooled by different people, so this separates people better than any
   single model or than requiring each model to agree.
4. The score must reach **3.6**. There is one comparison per attempt. The first version compared
   after 3, 4 and 5 frames, which gave an impostor several chances.
5. The same is done three more times with the forehead, the eyes, or the mouth and jaw blanked out.
   Each of these must reach **1.5**. See "Attackers who have the models" below.

## Strangers and the right person

The model constants come from one rendering of the data. The two limits were then chosen on three new
renderings, and measured once on three more, with different photos, distances, noise and head motion:

- strangers accepted: **2 of 690,477**, about 1 in 345,000 (95% confidence: below 1 in 109,000)
- the right person accepted on the first try: **95.5%**, about 1.2 seconds after the camera starts
- enrollments that failed: 1 of 197 people

Two more renderings were made later. The first had one stranger accepted in about 205,800 attempts. The
second, made for version 0.2.0 with the code as released, had **0 of 228,132**, accepted the right person
on the first try in 95.7% of cases, and failed to enroll 3 of 197 people. Over all of them that is 3 in
about 1.1 million, or 1 in 375,000 (95% confidence: below 1 in 128,000).

One more rendering compared enrolling with one view per direction, as tess does now, with the old way. It
accepted no strangers, and the right person on the first try in 95.8% of cases against 94.0%. Its attempts
are not in the total.

These data are infrared only. In practice the color sensor has a say as well: anyone it sees well enough and
scores below 2.0 is refused outright, whatever infrared says and however they turn their head. An attacker can
avoid that by darkening the room or covering the color lens, which leaves infrared and the head turn.

On nine older renderings the whole-face score alone reached 3.6 for 2 of 2,071,236 stranger attempts.
The extra checks can only lower that.

The first version (EdgeFace-S alone at 0.66) accepted about 1 in 5,000.

Microsoft requires a false accept rate below 1 in 100,000 and a true accept rate above 95% for
Windows Hello face, and suggests 2.5 million comparisons to claim the former with 96% confidence.
These results are consistent with that bar, with three limits that matter:

- The attempts come from 197 people, so they are not independent. What is really tested is about
  19,300 pairs of people.
- The people are mostly from one region and one age group. False accepts are more common between
  people who look alike, including close relatives.
- Nearly every person was photographed in one sitting. Day-to-day change will lower the 95.5%.

## Attackers who have the models

The three recognizers were public long before tess, and so is everything else here. Anyone can compute
a pattern that makes a stranger score as you, given a photo of you. Nothing in the code can be kept
secret to prevent that, so the question is how much it helps.

We attacked tess with complete knowledge of it: gradients through all three models, starting from the
victim's own infrared photo, trained to survive small movement, lighting and noise, and aimed at every
check at once. 48 pairs of people; success within the five attempts allowed:

- patterned glasses frames: 0%
- mask over mouth and jaw: 0%
- sticker on the forehead: 2.1%
- goggles or a band over the eyes: **0.5%**, down from 14% without the blanked-out checks
- **glasses and a mouth mask together: 35.5%**, against 42.5% without them
- the whole face covered with a picture of the victim: close to 100%, as expected

The blanked-out checks work because a pattern within one band cannot influence the check that does not
see that band: there the wearer is only a stranger, and 3 to 4% of strangers pass one such check by
natural resemblance. They hardly help once two bands are covered.

This was done on aligned pictures. A real attack also has to survive printing in infrared-visible ink
and the head turn, which makes it harder, but we have not measured by how much. Treat face as something
a prepared attacker with a photo of you and time at your lock screen may defeat. That is why it never
releases the login password, works only after a PIN, and stops after five failures.

## Pictures instead of a person

Rejected in every session, because no face is found: phone screens, ordinary photo prints, an empty
chair. A print made from a **near-infrared** photo is the hard case. It passes the single-view checks
in roughly 1 session in 10 (17 of 196).

**Head turn** (`liveness = "turn"`). After recognizing you, tess asks for a slight head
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

**Look in color** (`liveness = "color"`, with "Skip Color Check" off). After recognizing you in infrared, tess switches
to the color sensor for up to a second and a half and averages three pictures. To skip the head turn, the
face must be where infrared saw it, look like you in color, and have the small color differences that
skin, lips and eyes have. If anything is missing, the head turn is asked for instead, so a mistake here
costs a second, not access.

- *Color differences.* In small blocks of the face, tess measures how much the color varies beyond what
  brightness and smooth room light explain. Limit: 2% of 8,993 real faces (FairFace validation set) fall
  below it, between 1.1% and 2.8% in each of its seven groups, so skin tone hardly matters. Simulated
  from the same photos: gray prints, also in warm or uneven light, and evenly tinted ones passed 0% of the
  time; prints with a different tint for dark and bright parts 2.7%.
- *Same person in color.* Two of the recognizers also know color. Measured with `face-eval color` on LFW
  (13,233 press photos, often years apart), one photo against one other, everyone counted equally: the
  limit of 4.0 accepts 177 of 15,459,580 pairs of strangers (1 in 87,000) and 96.7% of pairs of the same
  person. Below 2.0 tess refuses instead of asking for a head turn. That stops 98.7% of strangers and hits
  1.8% of pairs of the same person. Enrolling keeps three fresh views, so real use should do better.
- *What it does not stop.* Color toner is nearly invisible in infrared and black toner is not, so one
  sheet can carry an infrared picture and a color picture of you at once. We have not tried it, but expect
  it to pass. So may two prints swapped at the right moment. This check is about as strong as asking for a
  color picture as well; the head turn is about depth.
- No real print has been tested. The Logitech Brio cannot run both sensors at once; it takes 0.2 to 1
  second to switch.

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

One person has used it with a Logitech Brio. With the look in color, 3 of 5 tries unlocked, in 2.1 to 2.5 seconds and
without a head turn. The other two were refused because the check that ignores the eyes scored too low. Before the look
in color existed: recognized in all 6 tries,
scoring 4.5 to 6.9 against a limit of 3.6, and unlocked in all 4 with the head turn working, in 2.0 to
4.6 seconds. The Brio lights only every other frame, which the simulated camera now does too; prints
gain nothing from that (1 of 197 accepted, against 2 with a steady light). `tools/camera-test.sh` tries
it with your camera, without installing tess. After that: enroll with and without
glasses, use it for several days, and try real infrared prints, and overprinted ones, against it.

## Reproducing

With `uv` installed. This part touches no TPM, camera, or PAM, so any machine will do. Fill in the
paths in a copy of `deploy/face.toml.example`.

    uv run tools/mockir/make_mock.py CBSR_DIR mock
    face-eval sessions --config eval.toml --mock mock --dump scores.csv
    face-eval verify   --config eval.toml --mock mock --kind turn        # or print_tilt
    face-eval recog    --detector yunet.onnx --recognizer edgeface_s.onnx --norm symmetric --raw mock/raw
