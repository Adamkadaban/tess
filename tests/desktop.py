#!/usr/bin/env python3
"""Drive the test VM's real login and lock screens: type on a virtual keyboard, save screenshots.

    sudo tests/desktop.py type TEXT | key NAME... | click X Y | shot FILE.png

Test VM only. The keyboard is a kernel input device, so GNOME sees it like a USB one. Screenshots are
read from the display controller, which works while the screen is locked.
"""
import subprocess
import sys
import time

from evdev import AbsInfo, UInput
from evdev import ecodes as e

NAMES = {" ": "SPACE", "\n": "ENTER", "-": "MINUS", ".": "DOT", "/": "SLASH", "=": "EQUAL", ";": "SEMICOLON", ",": "COMMA"}

LEFT = {"ctrl": "leftctrl", "shift": "leftshift", "alt": "leftalt", "super": "leftmeta"}


def key(ui, name):
    keys = [e.ecodes["KEY_" + LEFT.get(k, k).upper()] for k in name.split("+")]
    for k in keys:
        ui.write(e.EV_KEY, k, 1)
        ui.syn()
        time.sleep(0.02)
    for k in reversed(keys):
        ui.write(e.EV_KEY, k, 0)
    ui.syn()
    time.sleep(0.04)


def click(x, y):
    size = AbsInfo(0, 0, 65535, 0, 0, 0)
    screen = [int(v) for v in open("/sys/class/drm/card0-Virtual-1/modes").readline().split("x")]
    with UInput({e.EV_KEY: [e.BTN_LEFT, e.BTN_RIGHT], e.EV_ABS: [(e.ABS_X, size), (e.ABS_Y, size)]}, name="tess test mouse") as ui:
        time.sleep(0.7)
        ui.write(e.EV_ABS, e.ABS_X, x * 65535 // screen[0])
        ui.write(e.EV_ABS, e.ABS_Y, y * 65535 // screen[1])
        ui.syn()
        time.sleep(0.15)
        for down in (1, 0):
            ui.write(e.EV_KEY, e.BTN_LEFT, down)
            ui.syn()
            time.sleep(0.08)


def main():
    what, *args = sys.argv[1:]
    if what == "shot":
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-device", "/dev/dri/card0", "-f", "kmsgrab", "-i", "-", "-vf",
                        "hwdownload,format=bgr0", "-frames:v", "1", "-update", "1", args[0]], check=True)
        return
    if what == "click":
        click(int(args[0]), int(args[1]))
        return
    with UInput(name="tess test keyboard") as ui:
        time.sleep(2)  # until GNOME has noticed the new device, or it misses the first key
        for a in args:
            for part in [a] if what == "key" else a:
                if what == "type":
                    part = NAMES.get(part, part)
                    if len(part) == 1 and part.isupper():
                        part = "shift+" + part
                key(ui, part)
        time.sleep(0.2)


main()
