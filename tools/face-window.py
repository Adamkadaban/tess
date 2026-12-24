#!/usr/bin/python3
"""Window for trying face unlock with your own infrared camera. Started by tools/camera-test.sh.

    face-window.py FACE_LIVE CONFIG RESULTS.json

face-live does the work and owns the camera; this only shows it. Pictures arrive through a pipe, are
drawn once, and are never written anywhere. Needs GTK 4.14 and libadwaita 1.6 (python3-gi).
"""
import json
import os
import subprocess
import sys
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gsk, Gtk  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "../ui"))
from tess_widgets import HINTS, Guide, Mirror, accent, add_css, enroll_error, faded, good, label, rect, warn  # noqa: E402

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
          ("In color", 8.0), ("Color variation", 0.15), ("Head turn", 0.36), ("Shape during turn", 1.0))

REASONS = {
    "the face has no natural color": "The colors look like a print, not like skin.",
    "no face there in color": "Infrared saw a face, but the color camera did not.",
    "not recognized in color": "The face did not match well enough in color.",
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


class Window(Adw.ApplicationWindow):
    def __init__(self, app, command, results):
        super().__init__(application=app, title="Face Unlock Test", default_width=900, default_height=720,
                         width_request=360, height_request=600)
        self.command, self.results = command, results
        self.starts = 0
        self.step = None
        self.instruction = ""
        self.guide = None
        self.enrolled = False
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
        self.strict = Adw.SwitchRow(title="Always Turn", subtitle="Ask for a head turn even if the look in color is convincing")
        self.strict.add_css_class("card")
        self.strict.connect("notify::active", lambda *_: self.send(f"strict {'on' if self.strict.get_active() else 'off'}"))
        self.plot = Plot()
        self.legend = label("", "caption", use_markup=True)
        self.last = label("Last try", "heading")
        self.timing = label("No tries yet.", "caption", "dim-label")
        self.meaning = label("The first five compare you with the enrolled face: 0 is a typical stranger, higher is more alike. "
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
                            (self.strict, 24),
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
        self.instruction = text
        if title != self.title.get_label() or mood:
            self.speak(f"{title}. {text}")
        self.title.set_label(title)
        self.text.set_label(text)
        for name in ("good", "bad"):
            (self.title.add_css_class if name == mood else self.title.remove_css_class)(name)

    def speak(self, text):
        self.announce(text, Gtk.AccessibleAnnouncementPriority.MEDIUM)

    def hint(self, text):
        text = text or self.instruction
        if text != self.text.get_label():
            self.text.set_label(text)
            self.speak(text)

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
                pixels = process.stdout.read(size[0] * size[1] * size[2])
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
        self.mirror.clear()
        self.mirror.symbol("content-loading-symbolic")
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
        self.mirror.clear()
        self.subject_row.set_visible(False)
        self.redo.set_visible(False)
        self.say("The face test stopped", "The terminal it was started from shows why.", "bad")
        self.offer("Start Again", self.start)

    def on_frame(self):
        latest, self.latest = self.latest, None
        if latest is None or self.step is None:
            return
        message, pixels = latest
        face = message["face"]
        self.camera("Camera on")
        self.mirror.show_pixels(*message["image"], pixels, face and face["points"])
        note = message.get("note")
        if note is None:  # from the color sensor
            return
        self.facts["Face width"].set_label(f"{note['face_width']:.0f} pixels" if note["face_width"] else "")
        self.facts["Overexposed"].set_label("" if note["saturated"] is None else f"{100 * note['saturated']:.0f}%")
        self.facts["Brightness, up to 255"].set_label(f"{note['brightness']:.0f}")
        if self.guide and self.step != "check":
            self.guide.on_problem(note["skipped"], note["seconds"])

    def on_message(self, message):
        event = message["event"]
        if event == "ready":
            self.say("Try face unlock", "This turns on the infrared camera. You will see the picture here. It is never saved.")
            self.offer("Set Up Face", self.check)
        elif event == "facing" and self.step:
            self.mirror.turned(message["left"], message["down"])
        elif event == "kept" and self.step == "enroll":
            self.guide.on_kept(message["pose"])
            if self.guide.can_finish() and self.guide.missing():
                self.offer("Finish Now", self.finish, prominent=False)
        elif event == "color" and self.step == "try":
            self.mirror.wanted = ()
            self.say("Checking in color", "Keep looking at the camera.")
        elif event == "turn" and self.step == "try":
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
                self.mirror.clear()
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
        self.begin("enroll", "enroll")
        self.subject_row.set_visible(False)
        self.redo.set_visible(False)
        self.guide = Guide(self.mirror, self.say, self.hint, self.speak)

    def enrolled_now(self, result, error):
        if error:
            self.mirror.clear()
            why = enroll_error(error)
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
        missing = self.guide.missing()
        self.mirror.done = not missing
        dark = " It was too dark to see you in color, so it will always ask for a head turn." if not result["color_views"] else ""
        self.mirror.symbol("object-select-symbolic", "good" if not missing else None)
        if missing:
            self.rest("Set up, but not completely", f"Missing: {', '.join(missing)}. You can try it anyway.{dark}")
        else:
            self.rest("Your face is set up", dark.strip() or "Now see whether it unlocks.", "good")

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
        self.mirror.clear()
        self.mirror.symbol("avatar-default-symbolic")
        if self.enrolled and not self.step:
            _, _, welcome = SUBJECTS[self.subject.get_selected()]
            self.say("Ready", "This should unlock." if welcome else "This should be refused.")

    def unlock(self):
        self.begin("try", f"try {SUBJECTS[self.subject.get_selected()][1]}")
        self.say("Look at the camera", "Do not turn yet.")
        self.guide = Guide.watching(self.mirror, self.say, self.hint, self.speak)

    def tried(self, result, error):
        self.mirror.clear()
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
        color, needed = result["color"] or {}, result["color_needed"]
        rows = list(zip(scores, result["needed"])) + [(color.get("score"), needed["score"]), (color.get("variation"), needed["variation"]),
                                                       (result["nose_shift"], result["nose_shift_needed"]),
                                                       (result["roundness"], result["roundness_needed"])]
        for i, ((name, _), (meter, text), (value, needed)) in enumerate(zip(METERS, self.meters, rows)):
            meter.set(value, needed)
            digits = 1 if i < 5 else 3 if i == 5 else 2
            text.set_label("" if value is None else f"{value:.{digits}f}")
            state = "not measured" if value is None else f"{value:.{digits}f}, {'enough' if value >= needed else 'too low'}"
            meter.set_tooltip_text(f"At least {needed:.{digits}f} is needed")
            meter.update_property([Gtk.AccessibleProperty.LABEL], [f"{name}: {state}, minimum {needed:.{digits}f}"])
        skipped = ", ".join(f"{n} {why}" for why, n in result["skipped"].items())
        compared = result["compared_after"]
        self.timing.set_label(" ".join(filter(None, (
            f"Compared after {compared:.1f} s, ended after {result['ended_after']:.1f} s." if compared
            else f"Ended after {result['ended_after']:.1f} s without a comparison.",
            f"In color after {color['seconds']:.1f} s more{': ' + color['problem'] if color['problem'] else ''}." if color else "",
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
        add_css()
        window = self.props.active_window or Window(self, self.command, self.results)
        window.present()


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: face-window.py FACE_LIVE CONFIG RESULTS.json")
    program, config, results = sys.argv[1:]
    App([program, config], results).run()


if __name__ == "__main__":
    main()
