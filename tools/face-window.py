#!/usr/bin/python3
"""Window for trying face unlock with your own infrared camera. Started by tools/camera-test.sh.

    face-window.py FACE_LIVE CONFIG RESULTS.json

face-live does the work and owns the camera; this only shows it. Pictures arrive through a pipe, are
drawn once, and are never written anywhere. Needs GTK 4.14 and libadwaita 1.6 (python3-gi).
"""
import json
import math
import subprocess
import sys
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Graphene, Gsk, Gtk  # noqa: E402

TURNS = ("left", "right", "up", "down")
# Where each direction sits on the ring, in degrees clockwise from the top. The picture is mirrored, so
# your left is on the left.
ANGLES = {"up": 0, "right": 90, "down": 180, "left": 270}

# What can be shown to the camera: text in the list, label in the results, whether it should unlock.
SUBJECTS = (
    ("Me", "me", True),
    ("Me, with glasses", "glasses", True),
    ("Me, in the dark", "dark room", True),
    ("A phone showing me", "phone", False),
    ("A printed photo of me", "photo", False),
    ("Someone else", "other person", False),
)
METERS = (("Whole face", 8.0), ("Forehead hidden", 8.0), ("Eyes hidden", 8.0), ("Mouth hidden", 8.0),
          ("Head turn", 0.36), ("Shape during turn", 1.0))

# What to do about a frame that could not be used.
HINTS = {
    "overexposed": "Too bright. Move back a little.",
    "face too small": "Come a little closer.",
    "no face": "Your face is not in view.",
    "too blurry": "Hold still for a moment.",
    "look at the camera": "Look towards the camera.",
    "low detector confidence": "Your face is hard to make out.",
    "bright surround, like paper": "This looks like a sheet of paper.",
    "looks like a picture": "This looks like a picture.",
    "not lit by the infrared emitter": "The infrared light does not reach your face.",
}
REASONS = {
    "not recognized": "The face did not match.",
    "turn your head a little": "Recognized, but the head turn was too small or too short.",
    "lost sight of your face": "Recognized, but the face left the picture during the turn.",
    "the face changed": "Recognized, but the face stopped matching during the turn.",
    "the face jumped": "Recognized, but the face moved too suddenly.",
    "overexposed": "The face was too bright. Move back a little.",
    "nothing lit in front of the camera": "There was nothing in front of the camera.",
    "no usable face frames": "No face was found.",
    "camera produced no emitter-off frame": "The infrared light was already on. Close other apps that use the camera.",
}
ENROLL_ERRORS = {
    "a different face appeared": "Another face appeared. Only you should be in view.",
    "usable samples captured": "There were not enough clear views. Sit a little further back and try again.",
}

CSS = """
.stage-title { font-size: 1.9em; font-weight: 700; }
.stage-text { font-size: 1.1em; }
.good { color: var(--success-color); }
.bad { color: var(--error-color); }
"""


def color(spec, alpha=1.0):
    c = Gdk.RGBA()
    c.parse(spec)
    c.alpha = alpha
    return c


def faded(c, alpha):
    c = c.copy()
    c.alpha = alpha
    return c


def rect(x, y, w, h):
    return Graphene.Rect().init(x, y, w, h)


def style():
    return Adw.StyleManager.get_default()


def accent():
    return style().get_accent_color_rgba()


def good():
    return color("#78e9ab" if style().get_dark() else "#007c3d")


def warn():
    return color("#ffc252" if style().get_dark() else "#905400")


class Mirror(Gtk.Widget):
    """The live picture in a circle, with a ring that shows which way to turn and how far."""

    def __init__(self):
        super().__init__(hexpand=True, vexpand=True, width_request=280, height_request=280)
        self.texture = None
        self.points = None
        self.show_points = False
        self.progress = dict.fromkeys(TURNS, 0.0)
        self.kept = set()
        self.wanted = ()
        self.next = None
        self.done = False
        self.icon = Gtk.Image(pixel_size=96)
        self.icon.set_parent(self)
        self.symbol("avatar-default-symbolic")

    def do_measure(self, _orientation, _for_size):
        return 280, 460, -1, -1

    def do_size_allocate(self, w, h, baseline):
        self.icon.allocate(w, h, baseline, None)

    def do_dispose(self):
        if self.icon:
            self.icon.unparent()
            self.icon = None
        Gtk.Widget.do_dispose(self)

    def symbol(self, name, mood="dim-label"):
        """What the circle holds when there is no picture."""
        self.icon.set_from_icon_name(name)
        self.icon.set_css_classes([mood] if mood else [])

    def show(self, texture, points):
        self.texture, self.points = texture, points
        self.icon.set_visible(texture is None)
        self.queue_draw()

    def arc(self, middle, sweep, cx, cy, r):
        a, b = (math.radians(middle - 90 + s * sweep / 2) for s in (-1, 1))
        path = Gsk.PathBuilder()
        path.move_to(cx + r * math.cos(a), cy + r * math.sin(a))
        path.svg_arc_to(r, r, 0, sweep > 180, True, cx + r * math.cos(b), cy + r * math.sin(b))
        return path.to_path()

    def do_snapshot(self, snapshot):
        w, h = self.get_width(), self.get_height()
        outer = min(w, h) / 2 - 6
        r = outer - 18
        cx, cy = w / 2, h / 2
        fg = self.get_color()
        box = rect(cx - r, cy - r, 2 * r, 2 * r)
        round_box = Gsk.RoundedRect()
        round_box.init_from_rect(box, r)
        snapshot.push_rounded_clip(round_box)
        snapshot.append_color(faded(fg, 0.07), box)
        if self.texture:
            snapshot.save()
            snapshot.translate(Graphene.Point().init(cx, 0))
            snapshot.scale(-1, 1)
            snapshot.translate(Graphene.Point().init(-cx, 0))
            snapshot.append_scaled_texture(self.texture, Gsk.ScalingFilter.TRILINEAR, box)
            if self.show_points and self.points:
                k = 2 * r / self.texture.get_width()
                for x, y in self.points:
                    dot = Gsk.PathBuilder()
                    dot.add_circle(Graphene.Point().init(cx - r + x * k, cy - r + y * k), 3.5)
                    snapshot.append_fill(dot.to_path(), Gsk.FillRule.WINDING, accent())
            snapshot.restore()
        snapshot.pop()

        self.snapshot_child(self.icon, snapshot)

        stroke = Gsk.Stroke.new(7)
        stroke.set_line_cap(Gsk.LineCap.ROUND)
        if self.done:
            snapshot.append_stroke(self.arc(0, 359.9, cx, cy, outer), stroke, good())
            return
        for turn in TURNS:
            if turn not in self.wanted and turn not in self.kept:
                continue
            full = 74
            snapshot.append_stroke(self.arc(ANGLES[turn], full, cx, cy, outer), stroke, faded(fg, 0.15))
            # Only a view that was kept closes the segment.
            part = 1.0 if turn in self.kept else min(self.progress[turn], 1.0) * 0.9
            if part > 0.08:
                snapshot.append_stroke(self.arc(ANGLES[turn], full * part, cx, cy, outer), stroke,
                                       good() if turn in self.kept else accent())
        arrows = [self.next] if self.next else [t for t in self.wanted if t not in self.kept] if len(self.wanted) == 2 else []
        for turn in arrows:
            self.arrow(snapshot, turn, cx, cy, r - 30)

    def arrow(self, snapshot, turn, cx, cy, r):
        """A chevron just inside the picture, readable from the corner of the eye."""
        a = math.radians(ANGLES[turn] - 90)
        (dx, dy), size = (math.cos(a), math.sin(a)), 13
        x, y = cx + r * dx, cy + r * dy
        middle = Graphene.Point().init(x, y)
        disc = Gsk.PathBuilder()
        disc.add_circle(middle, 24)
        snapshot.append_fill(disc.to_path(), Gsk.FillRule.WINDING, accent())
        path = Gsk.PathBuilder()
        tip = (x + dx * size * 0.5, y + dy * size * 0.5)
        path.move_to(tip[0] - dx * size - dy * size, tip[1] - dy * size + dx * size)
        path.line_to(*tip)
        path.line_to(tip[0] - dx * size + dy * size, tip[1] - dy * size - dx * size)
        stroke = Gsk.Stroke.new(4)
        stroke.set_line_cap(Gsk.LineCap.ROUND)
        stroke.set_line_join(Gsk.LineJoin.ROUND)
        snapshot.append_stroke(path.to_path(), stroke, color("white"))


class Meter(Gtk.Widget):
    """A bar with a mark at the value that is needed."""

    def __init__(self, top):
        super().__init__(hexpand=True, valign=Gtk.Align.CENTER, height_request=14, accessible_role=Gtk.AccessibleRole.IMG)
        self.top, self.value, self.needed = top, None, 0.0

    def do_measure(self, orientation, _for_size):
        return (80, 120, -1, -1) if orientation == Gtk.Orientation.HORIZONTAL else (14, 14, -1, -1)

    def set(self, value, needed):
        self.value, self.needed = value, needed
        self.queue_draw()

    def bar(self, snapshot, width, paint):
        shape = Gsk.RoundedRect()
        shape.init_from_rect(rect(0, 4, width, 6), 3)
        snapshot.push_rounded_clip(shape)
        snapshot.append_color(paint, rect(0, 4, width, 6))
        snapshot.pop()

    def do_snapshot(self, snapshot):
        w, fg = self.get_width(), self.get_color()
        self.bar(snapshot, w, faded(fg, 0.12))
        if self.value is None:
            return
        part = max(0.0, min(self.value / self.top, 1.0))
        self.bar(snapshot, max(6, w * part), good() if self.value >= self.needed else warn())
        snapshot.append_color(fg, rect(w * self.needed / self.top - 1, 0, 2, 14))


class Plot(Gtk.Widget):
    """Likeness and head turn over the last try, against what each needs."""

    def __init__(self):
        super().__init__(hexpand=True, height_request=96)
        self.rows, self.needed = [], 0.18
        self.set_visible(False)

    def do_measure(self, orientation, _for_size):
        return (120, 260, -1, -1) if orientation == Gtk.Orientation.HORIZONTAL else (96, 96, -1, -1)

    def set(self, rows, needed):
        self.rows, self.needed = rows, needed
        self.set_visible(len(rows) > 1)
        self.queue_draw()

    def do_snapshot(self, snapshot):
        w, h, fg = self.get_width(), self.get_height(), self.get_color()
        snapshot.append_color(faded(fg, 0.15), rect(0, h - 1, w, 1))
        rows = [r for r in self.rows if r.get("similarity") is not None]
        if len(rows) < 2:
            return
        start, end = rows[0]["seconds"], rows[-1]["seconds"]
        # Twice the turn needed fills the height, or more if the turn went further.
        needed = self.needed
        tallest = max([2 * needed] + [1.05 * (r["nose_shift"] or 0) for r in rows])
        for key, top, paint in (("similarity", 1.0, faded(fg, 0.55)), ("nose_shift", tallest, accent())):
            path = Gsk.PathBuilder()
            for i, r in enumerate(rows):
                x = w * (r["seconds"] - start) / max(end - start, 0.01)
                y = 2 + (h - 4) * (1 - min((r[key] or 0) / top, 1))
                (path.line_to if i else path.move_to)(x, y)
            snapshot.append_stroke(path.to_path(), Gsk.Stroke.new(2), paint)
        dashes = Gsk.Stroke.new(1)
        dashes.set_dash([4, 4])
        line = Gsk.PathBuilder()
        level = 2 + (h - 4) * (1 - needed / tallest)
        line.move_to(0, level)
        line.line_to(w, level)
        snapshot.append_stroke(line.to_path(), dashes, faded(accent(), 0.7))


def label(text="", *classes, **props):
    return Gtk.Label(label=text, css_classes=list(classes), **{"xalign": 0, "wrap": True, **props})


class Window(Adw.ApplicationWindow):
    def __init__(self, app, command, results):
        super().__init__(application=app, title="Face Unlock Test", default_width=900, default_height=720,
                         width_request=360, height_request=600)
        self.command, self.results = command, results
        self.starts = 0
        self.step = None
        self.instruction = ""
        self.hint = None
        self.kept = []
        self.enrolled = False
        self.recognized = False
        self.tries = []
        self.latest = None
        self.build()
        self.start()
        self.connect("close-request", self.on_close)

    # Layout

    def build(self):
        self.heading = Adw.WindowTitle(title="Face Unlock Test", subtitle="Camera off")
        details = Gtk.ToggleButton(icon_name="sidebar-show-right-symbolic", tooltip_text="Details (F9)")
        header = Adw.HeaderBar(title_widget=self.heading)
        header.pack_end(details)
        self.redo = Gtk.Button(label="Set Up Again", halign=Gtk.Align.CENTER, css_classes=["flat"], visible=False)
        self.redo.connect("clicked", lambda *_: self.enroll())

        self.mirror = Mirror()
        self.title = label("", "stage-title", xalign=0.5, justify=Gtk.Justification.CENTER)
        self.text = label("", "dim-label", "stage-text", xalign=0.5, justify=Gtk.Justification.CENTER, max_width_chars=46, lines=2,
                          height_request=48, valign=Gtk.Align.START, yalign=0)
        self.subject = Gtk.DropDown.new_from_strings([s[0] for s in SUBJECTS])
        self.subject.connect("notify::selected", lambda *_: self.on_subject())
        self.subject_row = Gtk.Box(spacing=12, halign=Gtk.Align.CENTER, visible=False)
        in_front = Gtk.Label(label="In front of the camera")
        in_front.set_mnemonic_widget(self.subject)
        self.subject_row.append(in_front)
        self.subject_row.append(self.subject)
        self.button = Gtk.Button(halign=Gtk.Align.CENTER, css_classes=["pill", "suggested-action"], width_request=200)
        self.button.connect("clicked", lambda *_: self.action())

        stage = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0, margin_top=6, margin_bottom=24, margin_start=24,
                        margin_end=24)
        for widget, gap in ((self.mirror, 0), (self.title, 18), (self.text, 6), (self.subject_row, 6), (self.button, 18), (self.redo, 6)):
            widget.set_margin_top(gap)
            stage.append(widget)

        self.split = Adw.OverlaySplitView(content=stage, sidebar=self.build_details(), show_sidebar=False,
                                          sidebar_position=Gtk.PackType.END, max_sidebar_width=340, min_sidebar_width=300)
        details.bind_property("active", self.split, "show-sidebar", 1 | 2)
        self.split.connect("notify::show-sidebar", self.on_details)
        narrow = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 700px"))
        narrow.add_setter(self.split, "collapsed", True)
        self.add_breakpoint(narrow)

        view = Adw.ToolbarView(content=self.split)
        view.add_top_bar(header)
        self.set_content(view)

        keys = Gtk.ShortcutController(scope=Gtk.ShortcutScope.MANAGED)
        for key, run in (("Escape", self.halt), ("F9", lambda: details.set_active(not details.get_active()))):
            keys.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string(key),
                                               Gtk.CallbackAction.new(lambda *_, run=run: run() is None)))
        self.add_controller(keys)

    def build_details(self):
        grid = Gtk.Grid(column_spacing=12, row_spacing=9)
        self.meters = []
        for i, (name, top) in enumerate(METERS):
            meter = Meter(top)
            value = label("", "numeric", xalign=1, width_chars=5, wrap=False)
            grid.attach(label(name, wrap=False), 0, i, 1, 1)
            grid.attach(meter, 1, i, 1, 1)
            grid.attach(value, 2, i, 1, 1)
            self.meters.append((meter, value))
        self.plot = Plot()
        self.legend = label("", "caption", use_markup=True)
        self.last = label("Last try", "heading")
        self.timing = label("No tries yet.", "caption", "dim-label")
        self.meaning = label("The top four compare you with the enrolled face: 0 is a typical stranger, higher is more alike. "
                             "The mark on each bar is the minimum.", "caption", "dim-label")
        self.live = Gtk.Grid(column_spacing=12, row_spacing=6)
        self.facts = {}
        for i, name in enumerate(("Frame rate", "Brightness, up to 255", "Face width", "Overexposed", "Time per frame")):
            self.facts[name] = label("", "numeric", xalign=1, hexpand=True)
            self.live.attach(label(name, wrap=False), 0, i, 1, 1)
            self.live.attach(self.facts[name], 1, i, 1, 1)
        self.totals = Gtk.Grid(column_spacing=12, row_spacing=6)
        saved = label("The dots on the picture are the eyes, nose and mouth it found. Scores and timings are saved in "
                      "camera-tests. Pictures are never saved.", "caption", "dim-label")

        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, margin_top=12, margin_bottom=24, margin_start=18, margin_end=18)
        for widget, gap in ((self.last, 0), (self.timing, 2), (grid, 12), (self.meaning, 10), (self.plot, 18), (self.legend, 6),
                            (label("Camera", "heading"), 28), (self.live, 8), (label("Tries", "heading"), 28), (self.totals, 8),
                            (saved, 28)):
            widget.set_margin_top(gap)
            column.append(widget)
        self.show_totals()
        return Gtk.ScrolledWindow(child=column, hscrollbar_policy=Gtk.PolicyType.NEVER)

    def on_details(self, *_):
        self.mirror.show_points = self.split.get_show_sidebar()
        self.mirror.queue_draw()

    # What the stage says

    def say(self, title, text="", mood=None):
        self.instruction, self.hint = text, None
        if title != self.title.get_label() or mood:
            self.announce(f"{title}. {text}", Gtk.AccessibleAnnouncementPriority.MEDIUM)
        self.title.set_label(title)
        self.text.set_label(text)
        for name in ("good", "bad"):
            (self.title.add_css_class if name == mood else self.title.remove_css_class)(name)

    def offer(self, text, action, prominent=True):
        self.button.set_label(text)
        self.button.set_tooltip_text("Esc" if text == "Stop" else None)
        self.button.set_sensitive(action is not None)
        self.action = action or (lambda: None)
        (self.button.add_css_class if prominent else self.button.remove_css_class)("suggested-action")
        if action:
            self.button.grab_focus()

    def camera(self, state):
        self.heading.set_subtitle(state)
        if state != "Camera on":
            self.latest = None
            self.mirror.show(None, None)

    # The program that owns the camera

    def start(self):
        self.enrolled = False
        self.starts += 1
        self.mirror.symbol("avatar-default-symbolic")
        self.say("Getting ready", "Loading the face models.")
        self.offer("Set Up Face", None)
        # A new file after a restart, so that earlier results are not overwritten.
        results = self.results if self.starts == 1 else self.results.replace(".json", f"-{self.starts}.json")
        self.process = subprocess.Popen([*self.command, results, "--serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        threading.Thread(target=self.listen, args=(self.process,), daemon=True).start()

    def listen(self, process):
        while line := process.stdout.readline():
            try:
                message = json.loads(line)
            except ValueError:
                break
            if size := message.get("image"):
                pixels = process.stdout.read(size[0] * size[1])
                # Only the newest picture is worth drawing if the window falls behind.
                waiting, self.latest = self.latest, (message, pixels)
                if waiting is None:
                    GLib.idle_add(self.on_frame)
            else:
                GLib.idle_add(self.on_message, message)
        process.wait()
        GLib.idle_add(self.on_exit, process)

    def send(self, command):
        try:
            self.process.stdin.write((command + "\n").encode())
            self.process.stdin.flush()
        except OSError:
            pass

    def begin(self, step, command):
        self.step = step
        self.mirror.done = False
        self.mirror.next = None
        self.mirror.symbol("content-loading-symbolic")
        self.mirror.kept = set()
        self.mirror.wanted = ()
        self.mirror.progress = dict.fromkeys(TURNS, 0.0)
        self.subject_row.set_sensitive(False)
        # Keeps its place during a try, so that nothing moves.
        self.redo.set_opacity(0)
        self.redo.set_sensitive(False)
        self.camera("Starting the camera")
        self.offer("Stop", self.halt, prominent=False)
        self.send(command)

    def halt(self):
        if self.step:
            self.offer("Stopping", None, prominent=False)
            self.send("stop")

    def finish(self):
        self.offer("Finishing", None, prominent=False)
        self.send("finish")

    def on_close(self, *_):
        # Ending the program switches the camera off.
        self.process.kill()
        return False

    def on_exit(self, process):
        if process is not self.process:
            return
        self.step = None
        self.camera("Camera off")
        self.mirror.symbol("dialog-error-symbolic")
        self.mirror.wanted, self.mirror.next, self.mirror.kept, self.mirror.done = (), None, set(), False
        self.subject_row.set_visible(False)
        self.redo.set_visible(False)
        self.say("The face test stopped", "The terminal it was started from shows why.", "bad")
        self.offer("Start Again", self.start)

    def on_frame(self):
        latest, self.latest = self.latest, None
        if latest is None or self.step is None:
            return
        message, pixels = latest
        w, h = message["image"]
        texture = Gdk.MemoryTexture.new(w, h, Gdk.MemoryFormat.G8, GLib.Bytes.new(pixels), w)
        note, face = message["note"], message["face"]
        self.heading.set_subtitle("Camera on")
        self.mirror.show(texture, face and face["points"])
        self.facts["Face width"].set_label(f"{note['face_width']:.0f} pixels" if note["face_width"] else "")
        self.facts["Overexposed"].set_label("" if note["saturated"] is None else f"{100 * note['saturated']:.0f}%")
        self.facts["Brightness, up to 255"].set_label(f"{note['brightness']:.0f}")
        self.on_hint(note)

    def on_hint(self, note):
        """Say what is wrong once it has been wrong for a moment; single bad frames are normal."""
        hint = None if self.step == "check" else HINTS.get(note["skipped"])
        if self.step == "enroll" and self.kept and note["skipped"] == "look at the camera":
            hint = "A little too far. Turn back slightly."
        if hint is None:
            self.hint = None
            text = self.holding() or self.instruction
        else:
            if self.hint is None or self.hint[0] != hint:
                self.hint = (hint, note["seconds"])
            if note["seconds"] - self.hint[1] < 0.4:
                return
            text = hint
        if text != self.text.get_label():
            self.text.set_label(text)
            if hint:
                self.announce(hint, Gtk.AccessibleAnnouncementPriority.MEDIUM)

    def holding(self):
        """Far enough, but the view is not kept yet."""
        there = any(self.mirror.progress[t] >= 1 for t in self.mirror.wanted if t not in self.mirror.kept)
        return "Hold it there." if there else None

    def on_message(self, message):
        event = message["event"]
        if event == "ready":
            self.say("Try face unlock", "This turns on the infrared camera. You will see the picture here. It is never saved.")
            self.offer("Set Up Face", self.check)
        elif event == "facing" and self.step:
            x, y = message["left"], message["down"]
            # A diagonal head counts for its stronger direction only, as in face-live.
            x, y = (x, 0) if abs(x) >= abs(y) else (0, y)
            self.mirror.progress.update(left=x, right=-x, up=-y, down=y)
        elif event == "kept" and self.step == "enroll":
            self.kept.append(message["pose"])
            self.mirror.kept = set(self.kept) & set(TURNS)
            if message["pose"] in TURNS:
                done = len(self.mirror.kept)
                self.announce(f"{message['pose']} done, {done} of {len(TURNS)}.", Gtk.AccessibleAnnouncementPriority.MEDIUM)
            if {"left", "right"} <= self.mirror.kept:
                self.offer("Finish Now", self.finish, prominent=False)
            self.guide()
        elif event == "recognized":
            self.recognized = True
            self.mirror.wanted = ("left", "right")
            shown = SUBJECTS[self.subject.get_selected()][1]
            what = {"phone": "Now turn the phone a little", "photo": "Now turn the photo a little"}
            self.say(what.get(shown, "Now turn your head a little"), "To one side, and hold it there.")
        elif event == "done":
            step, self.step = message["step"], None
            self.camera("Camera off")
            self.mirror.next = None
            self.mirror.symbol("avatar-default-symbolic")
            self.subject_row.set_sensitive(True)
            error = message.get("error")
            if error == "stopped":
                self.mirror.wanted = ()
                self.mirror.kept = set()
                self.rest("Stopped", "The camera is off.")
            else:
                {"check": self.checked, "enroll": self.enrolled_now, "try": self.tried}[step](message.get("result"), error)

    # Steps

    def check(self):
        self.begin("check", "check")
        self.say("Checking the camera", "Sit the way you usually do.")

    def checked(self, result, error):
        problem = error
        if result:
            face = result["face"] or {}
            self.facts["Frame rate"].set_label(f"{result['fps']:.0f} per second")
            if "milliseconds" in face:
                self.facts["Time per frame"].set_label(f"{face['milliseconds']} ms")
            if not result["lit_frames"]:
                problem = "The infrared light never came on. Is the lens covered, or is another app using the camera?"
            elif not result["dark_frames"]:
                problem = "The infrared light was already on. Close other apps that use the camera."
            elif not face.get("width"):
                problem = "No face was found. Sit in front of the camera and try again."
        if problem:
            self.mirror.symbol("camera-disabled-symbolic")
            self.say("The camera is not ready", problem, "bad")
            self.offer("Check Again", self.check)
        else:
            self.enroll()

    def enroll(self):
        self.kept = []
        self.begin("enroll", "enroll")
        self.mirror.wanted = TURNS
        self.subject_row.set_visible(False)
        self.redo.set_visible(False)
        self.guide()

    def missing(self):
        return [t for t in TURNS if t not in self.kept]

    def guide(self):
        missing = self.missing()
        if not self.kept:
            title = "Look straight at the camera"
        elif missing:
            title = {"left": "Turn a little to your left", "right": "Turn a little to your right",
                     "up": "Tilt your head up a little", "down": "Tilt your head down a little"}[missing[0]]
        else:
            title = "Look straight ahead again"
        self.mirror.next = missing[0] if self.kept and missing else None
        if not self.kept:
            self.say(title, "Hold still for a moment.")
        else:
            self.say(title, f"{len(TURNS) - len(missing)} of {len(TURNS)} directions done." if missing else "Almost done.")

    def enrolled_now(self, result, error):
        if error:
            self.mirror.kept = set()
            self.mirror.wanted = ()
            why = next((text for part, text in ENROLL_ERRORS.items() if part in error), f"{error[:1].upper()}{error[1:]}.")
            if self.enrolled:
                self.rest("Setting up again failed", f"{why} Your earlier setup is still in use.", "bad")
            else:
                self.say("That did not work", why, "bad")
                self.offer("Try Again", self.enroll)
            return
        self.enrolled = True
        self.subject.set_selected(0)
        self.tries = []
        self.show_totals()
        missing = self.missing()
        self.mirror.done = not missing
        self.mirror.wanted = TURNS if missing else ()
        self.mirror.symbol("object-select-symbolic", "good" if not missing else None)
        if missing:
            self.rest("Set up, but not completely", f"Missing: {', '.join(missing)}. You can try it anyway.")
        else:
            self.rest("Your face is set up", "Now see whether it unlocks.", "good")

    def rest(self, title, text, mood=None):
        self.say(title, text, mood)
        self.subject_row.set_visible(self.enrolled)
        self.redo.set_visible(self.enrolled)
        self.redo.set_opacity(1)
        self.redo.set_sensitive(True)
        if self.enrolled:
            self.offer("Try to Unlock", self.unlock)
        else:
            self.offer("Set Up Face", self.check)

    def on_subject(self):
        self.mirror.done = False
        self.mirror.wanted = ()
        self.mirror.symbol("avatar-default-symbolic")
        self.mirror.queue_draw()
        if self.enrolled and not self.step:
            _, _, welcome = SUBJECTS[self.subject.get_selected()]
            self.say("Ready", "This should unlock." if welcome else "This should be refused.")

    def unlock(self):
        self.recognized = False
        self.begin("try", f"try {SUBJECTS[self.subject.get_selected()][1]}")
        self.say("Look at the camera", "Do not turn yet.")

    def tried(self, result, error):
        self.mirror.wanted = ()
        if error:
            self.rest("The try failed", error, "bad")
            return
        _, shown, welcome = SUBJECTS[self.subject.get_selected()]
        unlocked = result["unlocked"]
        self.show_try(SUBJECTS[self.subject.get_selected()][0], result)
        self.mirror.done = unlocked and welcome
        reason = REASONS.get(result["reason"], HINTS.get(result["reason"], (result["reason"] or "").capitalize()))
        if not unlocked and not result["counts_as_failure"]:
            # Nobody was compared, so this says nothing about whether it would have been refused.
            self.mirror.symbol("dialog-question-symbolic")
            self.rest("Nothing was tested", reason)
            return
        self.tries.append((shown, unlocked))
        self.show_totals()
        self.mirror.symbol("changes-allow-symbolic" if unlocked else "changes-prevent-symbolic",
                           "good" if unlocked == welcome else "bad")
        if unlocked:
            title = "Unlocked" if welcome else "Unlocked, but it should not have"
            text = f"It took {result['ended_after']:.1f} seconds."
        else:
            title = "Not unlocked" if welcome else "Refused, as it should be"
            text = reason
        self.rest(title, text, "good" if unlocked == welcome else "bad")

    # Details

    def show_try(self, who, result):
        self.last.set_label(f"Last try: {who[:1].lower()}{who[1:]}")
        scores = result["scores"] or [None] * 4
        rows = list(zip(scores, result["needed"])) + [(result["nose_shift"], result["nose_shift_needed"]),
                                                       (result["roundness"], result["roundness_needed"])]
        for i, ((name, _), (meter, text), (value, needed)) in enumerate(zip(METERS, self.meters, rows)):
            meter.set(value, needed)
            digits = 1 if i < 4 else 2
            text.set_label("" if value is None else f"{value:.{digits}f}")
            state = "not measured" if value is None else f"{value:.{digits}f}, {'enough' if value >= needed else 'too low'}"
            meter.set_tooltip_text(f"At least {needed:.{digits}f} is needed")
            meter.update_property([Gtk.AccessibleProperty.LABEL], [f"{name}: {state}, minimum {needed:.{digits}f}"])
        skipped = ", ".join(f"{n} {why}" for why, n in result["skipped"].items())
        compared = result["compared_after"]
        self.timing.set_label(" ".join(filter(None, (
            f"Compared after {compared:.1f} s, ended after {result['ended_after']:.1f} s." if compared
            else f"Ended after {result['ended_after']:.1f} s without a comparison.",
            f"Skipped frames: {skipped}." if skipped else ""))))
        self.plot.set(result["turning"], result["nose_shift_needed"])
        self.legend.set_markup(f'After being recognized: <span color="{self.hex(accent())}">head turn</span>, the turn needed '
                               "(dashed), and likeness (gray)." if len(result["turning"]) > 1 else "")

    @staticmethod
    def hex(c):
        return "#" + "".join(f"{round(255 * v):02x}" for v in (c.red, c.green, c.blue))

    def show_totals(self):
        while child := self.totals.get_first_child():
            self.totals.remove(child)
        seen = [s for s in SUBJECTS if any(t[0] == s[1] for t in self.tries)]
        for i, (name, shown, _) in enumerate(seen):
            of = [unlocked for what, unlocked in self.tries if what == shown]
            self.totals.attach(label(name), 0, i, 1, 1)
            self.totals.attach(label(f"unlocked {sum(of)} of {len(of)}", "numeric", xalign=1, hexpand=True), 1, i, 1, 1)
        if not seen:
            self.totals.attach(label("None yet.", "dim-label"), 0, 0, 1, 1)


class App(Adw.Application):
    def __init__(self, command, results):
        super().__init__(application_id="io.github.adamkadaban.TessFaceTest")
        self.command, self.results = command, results

    def do_activate(self):
        css = Gtk.CssProvider()
        css.load_from_string(CSS)
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        window = self.props.active_window or Window(self, self.command, self.results)
        window.present()


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: face-window.py FACE_LIVE CONFIG RESULTS.json")
    program, config, results = sys.argv[1:]
    App([program, config], results).run()


if __name__ == "__main__":
    main()
