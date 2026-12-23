"""Make sessions look like a camera whose infrared light is on only every other frame.

    flash.py SRC_DIR DST_DIR [--insert]

By default every other frame of the recording is replaced, so motion keeps its speed and half as many
lit frames remain, as on a Logitech Brio. --insert adds dark frames instead, for enrollments, whose
simulated poses last only a few frames each.
"""
import os
import shutil
import sys

src, dst = sys.argv[1:3]
insert = "--insert" in sys.argv
frames = sorted(f for f in os.listdir(src) if f.endswith(".pgm"))
dark = os.path.join(src, frames[0])
os.makedirs(dst, exist_ok=True)
out = 0
for i, name in enumerate(frames):
    lit = os.path.join(src, name)
    for f in ([dark, lit] if insert else [lit if i % 2 else dark]):
        shutil.copyfile(f, os.path.join(dst, f"{out:04d}.pgm"))
        out += 1
