"""What tess-settings and tools/face-window.py share: the live picture, the guidance around it, and how
to talk to tessd. Pictures are drawn once and never written anywhere."""
import json
import math
import socket
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Graphene, Gsk, Gtk  # noqa: E402

SOCKET = "/run/tess/tessd.sock"
NOT_RUNNING = "tess is not running"
TURNS = ("left", "right", "up", "down")
# Where each direction sits on the ring, in degrees clockwise from the top. The picture is mirrored, so
# your left is on the left.
ANGLES = {"up": 0, "right": 90, "down": 180, "left": 270}

# What to do about a picture that could not be used.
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
ENROLL_ERRORS = {
    "only darkness": "The camera sees only darkness. If nothing covers it, its infrared light did not turn on. Some built-in cameras "
                     "need extra setup on Linux for that, and until then face cannot be used.",
    "a different face appeared": "Another face appeared. Only you should be in view.",
    "usable samples captured": "There were not enough clear views. Sit a little further back and try again.",
}

CSS = """
.stage-title { font-size: 1.9em; font-weight: 700; }
.stage-text { font-size: 1.1em; }
.good { color: var(--success-color); }
.bad { color: var(--error-color); }
.code { font-family: monospace; font-size: 1.35em; letter-spacing: 1px; }
"""


def add_css():
    css = Gtk.CssProvider()
    css.load_from_string(CSS)
    Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


def color(spec):
    c = Gdk.RGBA()
    c.parse(spec)
    return c


def faded(c, alpha):
    c = c.copy()
    c.alpha = alpha
    return c


def rect(x, y, w, h):
    return Graphene.Rect().init(x, y, w, h)


def dark():
    return Adw.StyleManager.get_default().get_dark()


def accent():
    return Adw.StyleManager.get_default().get_accent_color_rgba()


def good():
    return color("#78e9ab" if dark() else "#007c3d")


def warn():
    return color("#ffc252" if dark() else "#905400")


def label(text="", *classes, **props):
    return Gtk.Label(label=text, css_classes=list(classes), **{"xalign": 0, "wrap": True, **props})


def sentence(text):
    text = text.strip()
    return text[:1].upper() + text[1:] + ("" if text.endswith((".", "!", "?")) else ".")


def enroll_error(text):
    return next((say for part, say in ENROLL_ERRORS.items() if part in text), sentence(text))


class Mirror(Gtk.Widget):
    """The live picture in a circle, with a ring that shows which way to turn and how far."""

    def __init__(self, size=460):
        super().__init__(hexpand=True, vexpand=True, width_request=280, height_request=280)
        self.size = size
        self.texture = None
        self.points = None
        self.show_points = False
        self.clear()
        self.icon = Gtk.Image(pixel_size=96)
        self.icon.set_parent(self)
        self.symbol("avatar-default-symbolic")

    def clear(self):
        self.progress = dict.fromkeys(TURNS, 0.0)
        self.kept = set()
        self.wanted = ()
        self.next = None
        self.done = False
        self.queue_draw()

    def do_measure(self, _orientation, _for_size):
        return 280, self.size, -1, -1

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

    def show(self, texture, points=None):
        self.texture, self.points = texture, points
        self.icon.set_visible(texture is None)
        self.queue_draw()

    def show_pixels(self, width, height, channels, pixels, points=None):
        kind = Gdk.MemoryFormat.G8 if channels == 1 else Gdk.MemoryFormat.R8G8B8
        self.show(Gdk.MemoryTexture.new(width, height, kind, GLib.Bytes.new(pixels), width * channels), points)

    def turned(self, left, down):
        """How far the head points each way; 1 is far enough."""
        # A diagonal head counts for its stronger direction only, as in tess-face.
        x, y = (left, 0) if abs(left) >= abs(down) else (0, down)
        # Nobody looks perfectly straight, so the ring starts to fill only with a clear movement.
        def part(v):
            return max(0.0, (v - 0.4) / 0.6)
        self.progress.update(left=part(x), right=part(-x), up=part(-y), down=part(y))

    def far_enough(self):
        return any(self.progress[t] >= 1 for t in self.wanted if t not in self.kept)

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
            tw, th = self.texture.get_width(), self.texture.get_height()
            k = 2 * r / min(tw, th)
            left, top = cx - tw * k / 2, cy - th * k / 2
            snapshot.save()
            snapshot.translate(Graphene.Point().init(cx, 0))
            snapshot.scale(-1, 1)
            snapshot.translate(Graphene.Point().init(-cx, 0))
            snapshot.append_scaled_texture(self.texture, Gsk.ScalingFilter.TRILINEAR, rect(left, top, tw * k, th * k))
            if self.show_points and self.points:
                for x, y in self.points:
                    dot = Gsk.PathBuilder()
                    dot.add_circle(Graphene.Point().init(left + x * k, top + y * k), 3.5)
                    snapshot.append_fill(dot.to_path(), Gsk.FillRule.WINDING, accent())
            snapshot.restore()
        snapshot.pop()
        self.snapshot_child(self.icon, snapshot)

        stroke = Gsk.Stroke.new(7)
        stroke.set_line_cap(Gsk.LineCap.ROUND)
        if self.done:
            snapshot.append_stroke(self.arc(0, 359.9, cx, cy, outer), stroke, good())
            return
        full = 74
        for turn in TURNS:
            if turn not in self.wanted and turn not in self.kept:
                continue
            snapshot.append_stroke(self.arc(ANGLES[turn], full, cx, cy, outer), stroke, faded(fg, 0.15))
            # Only a view that was kept closes the segment.
            part = 1.0 if turn in self.kept else min(self.progress[turn], 1.0) * 0.9
            if part > 0.08:
                snapshot.append_stroke(self.arc(ANGLES[turn], full * part, cx, cy, outer), stroke,
                                       good() if turn in self.kept else accent())
        either = [t for t in self.wanted if t not in self.kept] if len(self.wanted) == 2 else []
        for turn in [self.next] if self.next else either:
            self.arrow(snapshot, turn, cx, cy, r - 30)

    def arrow(self, snapshot, turn, cx, cy, r):
        """A chevron just inside the picture, readable from the corner of the eye."""
        a = math.radians(ANGLES[turn] - 90)
        (dx, dy), size = (math.cos(a), math.sin(a)), 13
        x, y = cx + r * dx, cy + r * dy
        disc = Gsk.PathBuilder()
        disc.add_circle(Graphene.Point().init(x, y), 24)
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


class Guide:
    """Walks someone through enrolling: which way to turn next, and what is wrong with the picture.
    `say(title, text)` starts an instruction, `hint(text)` replaces its second line for a while."""

    def __init__(self, mirror, say, hint, announce):
        self.mirror, self.say, self.hint, self.announce = mirror, say, hint, announce
        self.kept = []
        self.wrong = None
        mirror.clear()
        mirror.wanted = TURNS
        self.instruct()

    @classmethod
    def watching(cls, mirror, say, hint, announce):
        """Only hints about the picture, for an attempt to unlock."""
        self = cls.__new__(cls)
        self.mirror, self.say, self.hint, self.announce = mirror, say, hint, announce
        self.kept, self.wrong = [], None
        return self

    def missing(self):
        return [t for t in TURNS if t not in self.kept]

    def can_finish(self):
        return {"left", "right"} <= set(self.kept)

    def instruct(self):
        missing = self.missing()
        self.mirror.next = missing[0] if self.kept and missing else None
        if not self.kept:
            self.say("Look straight at the camera", "Hold still for a moment.")
        elif missing:
            title = {"left": "Turn a little to your left", "right": "Turn a little to your right",
                     "up": "Tilt your head up a little", "down": "Tilt your head down a little"}[missing[0]]
            self.say(title, f"{len(TURNS) - len(missing)} of {len(TURNS)} directions done.")
        else:
            self.say("Look straight ahead again", "Almost done.")

    def on_kept(self, pose):
        self.kept.append(pose)
        self.mirror.kept = set(self.kept) & set(TURNS)
        if pose in TURNS:
            self.announce(f"{pose} done, {len(self.mirror.kept)} of {len(TURNS)}.")
        self.instruct()

    def on_problem(self, problem, now):
        """Say what is wrong once it has been wrong for a moment; single bad pictures are normal."""
        hint = HINTS.get(problem)
        if self.kept and problem == "look at the camera":
            hint = "A little too far. Turn back slightly."
        if hint is None:
            self.wrong = None
            self.hint("Hold it there." if self.mirror.far_enough() else None)
        elif self.wrong is None or self.wrong[0] != hint:
            self.wrong = (hint, now)
        elif now - self.wrong[1] >= 0.4:
            self.hint(hint)


class Call:
    """One request to tessd, answered on the main loop. `on_progress(message, pixels)` is called for each
    step on the way, `on_answer(response)` once at the end."""

    def __init__(self, request, on_answer, on_progress=None, timeout=60):
        self.on_answer, self.on_progress = on_answer, on_progress
        self.latest = None
        self.closed = False
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(timeout)
        threading.Thread(target=self.run, args=(request,), daemon=True).start()

    def run(self, request):
        try:
            self.socket.connect(SOCKET)
            self.socket.sendall(json.dumps(request).encode() + b"\n")
            stream = self.socket.makefile("rb")
            while line := stream.readline():
                message = json.loads(line)
                if message["result"] != "progress":
                    GLib.idle_add(self.finish, message)
                    return
                if message["stage"] == "picture":
                    pixels = stream.read(message["width"] * message["height"] * message["channels"])
                    # Only the newest picture is worth drawing if the window falls behind.
                    waiting, self.latest = self.latest, (message, pixels)
                    if waiting is None:
                        GLib.idle_add(self.picture)
                else:
                    GLib.idle_add(self.progress, message, None)
            error = "tess stopped answering"
        except TimeoutError:
            error = "tess did not answer in time"
        except (OSError, ValueError):
            error = NOT_RUNNING
        GLib.idle_add(self.finish, {"result": "error", "message": error})

    def picture(self):
        latest, self.latest = self.latest, None
        if latest:
            self.progress(*latest)

    def progress(self, message, pixels):
        if self.on_progress and not self.closed:
            self.on_progress(message, pixels)

    def finish(self, message):
        if not self.closed:
            self.close()
            self.on_answer(message)

    def tell(self, word):
        try:
            self.socket.sendall(word.encode())
        except OSError:
            pass

    def close(self):
        """Also ends a running face request, which switches the camera off."""
        self.closed = True
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.socket.close()
