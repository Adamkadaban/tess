#!/usr/bin/python3
"""Settings for tess: set up and change the PIN, and set up your face.

Everything is decided by tessd. Before anything that matters, people prove who they are in the authentication
window of their desktop. This one never asks for the PIN or password they have."""
import os
import sys

sys.path.insert(0, os.environ.get("TESS_UI", os.path.dirname(os.path.realpath(__file__))))

import gi  # noqa: E402

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402
from tess_widgets import NOT_RUNNING, Call, Guide, Mirror, add_css, enroll_error, label, sentence  # noqa: E402

APP = "io.github.adamkadaban.Tess"
WEBSITE = "https://github.com/Adamkadaban/tess"
FETCH_MODELS = "/usr/libexec/tess/fetch-models"
AUTHORIZE = "/usr/libexec/tess/authorize"
USER = GLib.get_user_name()
EXTENSION = "tess-face@adamkadaban.github.io"
FORCE = "\u2060".join("--force")  # word joiners, or a line may break after the hyphens
PIN_MIN, PIN_MAX = 4, 16
PIN_ADVICE = "Use at least 4 digits. 6 or more is better."


def version():
    try:
        with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "version")) as f:
            return f.read().strip()
    except OSError:
        return "development"


def tpm_help(message):
    """What to do about a TPM that tessd cannot use."""
    if "TPM" not in message:
        return sentence(message)
    if not os.path.exists("/dev/tpmrm0"):
        return "No TPM 2.0 chip found. Turn on TPM, PTT, or fTPM in your firmware settings."
    return f"TPM error: {sentence(message)}"


def pam_text():
    """The sign-in configuration that login, sudo and the lock screen share."""
    try:
        with open("/etc/pam.d/common-auth") as f:
            return "\n".join(line for line in f if not line.lstrip().startswith("#"))
    except OSError:
        return None


def connected():
    """pam-auth-update leaves a file alone that an administrator edited, and then nothing asks tess."""
    text = pam_text()
    return text is None or "pam_tess.so" in text


def home_needs_password():
    return any(module in (pam_text() or "") for module in ("pam_fscrypt", "pam_ecryptfs", "pam_mount"))


def shell_extensions(method):
    try:
        return Gio.bus_get_sync(Gio.BusType.SESSION).call_sync(
            "org.gnome.Shell.Extensions", "/org/gnome/Shell/Extensions", "org.gnome.Shell.Extensions", method,
            GLib.Variant("(s)", (EXTENSION,)), None, 0, 3000).unpack()[0]
    except GLib.Error:
        return None


def lock_screen_uses_face():
    """True, False, or None if GNOME will only find the extension after signing out."""
    info = shell_extensions("GetExtensionInfo")
    return info.get("state") == 1 if info else None


def enable_extension():
    """Let the lock screen use face. False if that takes signing out first."""
    shell_extensions("EnableExtension")
    schema = Gio.SettingsSchemaSource.get_default().lookup("org.gnome.shell", True)
    if schema:
        shell = Gio.Settings(schema_id="org.gnome.shell")
        enabled = shell.get_strv("enabled-extensions")
        if EXTENSION not in enabled:
            shell.set_strv("enabled-extensions", [*enabled, EXTENSION])
    return bool(lock_screen_uses_face())


class Approved:
    """A request that tessd accepts only from someone who just authenticated. One authentication is good for a few
    minutes, so whoever sets up a PIN and then a face is asked once."""

    ticket = None

    def __init__(self, request, on_answer, on_progress=None, timeout=60):
        self.request, self.on_answer, self.on_progress, self.timeout = request, on_answer, on_progress, timeout
        self.call = None
        self.asked = self.closed = False
        if Approved.ticket:
            self.send()
        else:
            self.ask()

    def ask(self):
        self.asked = True
        self.call = Call({"op": "prepare", "user": USER}, self.authenticate, timeout=15)

    def authenticate(self, prepared):
        if prepared["result"] != "ok":
            self.on_answer(prepared)
            return
        try:
            process = Gio.Subprocess.new(["pkexec", AUTHORIZE], Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE)
        except GLib.Error as e:
            self.fail(e.message)
            return
        process.communicate_utf8_async(None, None, self.authenticated)

    def authenticated(self, process, result):
        _, ticket, errors = process.communicate_utf8_finish(result)
        if self.closed:
            return
        status = process.get_exit_status() if process.get_if_exited() else -1
        if status == 0:
            Approved.ticket = ticket.strip()
            self.send()
        elif status == 126:
            self.fail("")  # They closed the window.
        elif "agent" in errors:
            self.fail("No authentication dialog found. Run “tessctl” in a terminal.")
        elif status == 127:
            self.fail("Authentication failed.")
        else:
            self.fail((errors.strip().splitlines() or ["Authentication failed."])[-1].removeprefix("Error: "))

    def fail(self, message):
        self.on_answer({"result": "denied", "reason": "not_authorized", "message": message})

    def send(self):
        self.call = Call({**self.request, "proof": {"ticket": Approved.ticket}}, self.answered, self.progress, self.timeout)

    def progress(self, message, pixels):
        # Looked up each time, because FaceSetup takes over once the camera is on.
        if self.on_progress:
            self.on_progress(message, pixels)

    def answered(self, answer):
        if answer.get("reason") == "not_authorized" and not self.asked:
            self.ask()
            return
        self.on_answer(answer)

    def tell(self, word):
        self.call.tell(word)

    def close(self):
        self.closed = True
        if self.call:
            self.call.close()


class Form(Adw.Dialog):
    """An explanation, perhaps a few fields, one button, and whatever is wrong with them."""

    waiting = ""

    def __init__(self, title, text, fields, button, request, done):
        super().__init__(title=title, content_width=420)
        self.fields, self.request, self.done = {}, request, done
        self.running = None
        self.connect("closed", lambda *_: self.running and self.running.close())
        page = Adw.ToolbarView()
        page.add_top_bar(Adw.HeaderBar())
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18, margin_top=6, margin_bottom=24, margin_start=24, margin_end=24)
        box.append(label(text, xalign=0.5, justify=Gtk.Justification.CENTER))
        rows = Gtk.ListBox(css_classes=["boxed-list"], selection_mode=Gtk.SelectionMode.NONE)
        for key, name, kind in fields:
            row = Adw.PasswordEntryRow(title=name)
            if kind == "pin":
                row.set_input_purpose(Gtk.InputPurpose.PIN)
            row.connect("changed", lambda *_: self.check())
            row.connect("entry-activated", self.on_enter)
            rows.append(row)
            self.fields[key] = row
        if fields:
            box.append(rows)
        self.problem = label("", xalign=0.5, justify=Gtk.Justification.CENTER)
        box.append(self.problem)
        self.button = Gtk.Button(label=button, halign=Gtk.Align.CENTER, width_request=180,
                                 css_classes=["pill", "suggested-action"])
        self.button.connect("clicked", lambda *_: self.submit())
        box.append(self.button)
        page.set_content(box)
        self.set_child(page)
        self.set_focus(next(iter(self.fields.values()), self.button))
        self.check()

    def values(self):
        return {k: row.get_text() for k, row in self.fields.items()}

    def wrong(self):
        """What keeps the button off, and whether to say so already."""
        v = self.values()
        if "new_pin" in v:
            pin, again = v["new_pin"], v["again"]
            if pin and not (pin.isascii() and pin.isdigit()):
                return "Use digits 0 to 9 only.", True
            if len(pin) > PIN_MAX:
                return f"At most {PIN_MAX} digits.", True
            if len(pin) < PIN_MIN:
                return f"At least {PIN_MIN} digits.", bool(pin)
            if pin != again:
                return "PINs do not match.", len(again) >= len(pin)
        return ("", True) if all(v.values()) else ("Fill in all fields.", False)

    def check(self):
        text, say = self.wrong()
        self.problem.set_css_classes(["dim-label"])
        self.problem.set_label(text if say else "")
        self.button.set_sensitive(not text and self.running is None)

    def on_enter(self, row):
        """Enter goes to the next field that is still empty, and submits after the last one."""
        rows = list(self.fields.values())
        for later in rows[rows.index(row) + 1:]:
            if not later.get_text():
                later.grab_focus()
                return
        self.submit()

    def submit(self):
        if self.running or self.wrong()[0]:
            return
        self.button.set_sensitive(False)
        self.problem.set_css_classes(["dim-label"])
        self.problem.set_label(self.waiting)
        self.running = self.ask()

    def ask(self):
        return Approved(self.request(self.values()), self.on_answer)

    def on_answer(self, answer):
        self.running = None
        if answer["result"] in ("denied", "error"):
            self.check()
            self.problem.set_css_classes(["bad"])
            text = sentence(answer["message"]) if answer["message"] else ""
            self.problem.set_label(text)
            if text:
                self.announce(text, Gtk.AccessibleAnnouncementPriority.HIGH)
            return
        for row in self.fields.values():
            row.set_text("")
        self.close()
        self.done(answer)


class FaceForm(Form):
    """Starts the camera, and hands over to FaceSetup once tessd accepted that."""

    waiting = "Starting camera..."

    def __init__(self, parent, done):
        super().__init__("Set Up Face", "Uncover your face first. Only face measurements are saved on this computer, not photos.", (),
                         "Turn On Camera", None, None)
        self.parent, self.after = parent, done

    def ask(self):
        return Approved({"op": "face_enroll", "user": USER, "samples": 8, "pictures": True}, self.on_answer, self.on_accepted)

    def on_accepted(self, message, pixels):
        call, self.running = self.running, None
        setup = FaceSetup(call, self.parent, self.after)
        self.close()
        setup.present(self.parent)
        setup.on_progress(message, pixels)


class FaceSetup(Adw.Dialog):
    """The live picture and the guidance. The camera is on until it is done or closed."""

    def __init__(self, call, parent, done):
        super().__init__(title="Set Up Face", content_width=520, content_height=640)
        self.call, self.parent, self.done = call, parent, done
        call.on_answer, call.on_progress = self.on_answer, self.on_progress
        page = Adw.ToolbarView()
        page.add_top_bar(Adw.HeaderBar())
        self.mirror = Mirror(420)
        self.title_label = label("", "stage-title", xalign=0.5, justify=Gtk.Justification.CENTER)
        self.text = label("", "dim-label", "stage-text", xalign=0.5, justify=Gtk.Justification.CENTER, max_width_chars=44,
                          height_request=48, valign=Gtk.Align.START, yalign=0)
        self.button = Gtk.Button(halign=Gtk.Align.CENTER, css_classes=["pill"], width_request=200)
        self.button.connect("clicked", lambda *_: self.action())
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, margin_bottom=24, margin_start=24, margin_end=24)
        for widget, gap in ((self.mirror, 0), (self.title_label, 18), (self.text, 6), (self.button, 18)):
            widget.set_margin_top(gap)
            box.append(widget)
        page.set_content(box)
        self.set_child(page)
        self.connect("closed", lambda *_: self.call.close())
        self.mirror.symbol("content-loading-symbolic")
        self.guide = Guide(self.mirror, self.say, self.hint, self.speak)
        self.offer("Cancel", self.close)

    def say(self, title, text, mood=None):
        self.instruction = text
        if title != self.title_label.get_label() or mood:
            self.speak(f"{title}. {text}")
        self.title_label.set_label(title)
        self.title_label.set_css_classes(["stage-title", *([mood] if mood else [])])
        self.text.set_label(text)

    def hint(self, text):
        text = text or self.instruction
        if text != self.text.get_label():
            self.text.set_label(text)
            self.speak(text)

    def speak(self, text):
        self.announce(text, Gtk.AccessibleAnnouncementPriority.MEDIUM)

    def offer(self, text, action, prominent=False):
        self.button.set_label(text)
        self.action = action
        self.button.set_css_classes(["pill", *(["suggested-action"] if prominent else [])])

    def on_progress(self, message, pixels):
        stage = message["stage"]
        if stage == "picture":
            self.mirror.show_pixels(message["width"], message["height"], message["channels"], pixels, message["points"])
            self.guide.on_problem(message["problem"], GLib.get_monotonic_time() / 1e6)
        elif stage == "facing":
            self.mirror.turned(message["left"], message["down"])
        elif stage == "kept":
            self.guide.on_kept(message["pose"])
            if self.guide.can_finish() and self.guide.missing():
                self.offer("Finish Now", lambda: self.call.tell("finish"))

    def on_answer(self, answer):
        self.mirror.show(None)
        self.mirror.next = None
        if answer["result"] != "ok":
            self.mirror.clear()
            self.mirror.symbol("avatar-default-symbolic")
            self.say("Setup failed", enroll_error(answer["message"]), "bad")
            self.offer("Try Again", self.again, True)
            return
        missing = self.guide.missing()
        self.mirror.done = not missing
        self.mirror.symbol("object-select-symbolic", None if missing else "good")
        if enable_extension():
            text = "Lock the screen to test it. Your PIN still works."
        else:
            text = "Sign out and back in to use it on the lock screen."
        self.say("Face set up", text, "good")
        self.offer("Done", self.close, True)
        self.done()

    def again(self):
        self.close()
        FaceForm(self.parent, self.done).present(self.parent)


class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Tess", default_width=520, default_height=680, width_request=360,
                         height_request=400)
        self.toasts = Adw.ToastOverlay()
        view = Adw.ToolbarView(content=self.toasts)
        header = Adw.HeaderBar()
        menu = Gio.Menu()
        menu.append("About Tess", "app.about")
        header.pack_end(Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu, primary=True, tooltip_text="Main Menu"))
        view.add_top_bar(header)
        self.banner = Adw.Banner()
        self.banner.connect("button-clicked", lambda *_: self.change_pin())
        view.add_top_bar(self.banner)
        self.set_content(view)
        self.stack = Gtk.Stack()
        self.toasts.set_child(self.stack)
        self.stack.add_named(self.build_start(), "start")
        self.stack.add_named(self.build_settings(), "settings")
        self.status = {}
        self.downloading = False
        self.refresh()
        self.connect("notify::is-active", lambda *_: self.is_active() and self.refresh())

    def refresh(self, then=None):
        def answered(s):
            self.on_status(s)
            if then:
                then()
        Call({"op": "status", "user": USER}, answered, timeout=15)

    # Pages

    def build_start(self):
        self.start = Adw.StatusPage(icon_name=APP)
        self.start_button = Gtk.Button(halign=Gtk.Align.CENTER, css_classes=["pill", "suggested-action"])
        self.start_button.connect("clicked", lambda *_: self.start_action())
        self.start.set_child(self.start_button)
        return self.start

    def build_settings(self):
        page = Adw.PreferencesPage()
        self.pin = Adw.PreferencesGroup(title="PIN")
        self.pin_row = self.row(self.pin, "Change PIN", self.change_pin)
        page.add(self.pin)

        self.face = Adw.PreferencesGroup(title="Face")
        self.face_row = self.row(self.face, "", self.set_up_face)
        self.turn = self.switch("always_turn", "Always Ask for a Head Turn", "Slower, but harder to fool.")
        self.color = self.switch("color_only", "Always Check in Color", "Harder to fool, but won't work in the dark.")
        self.remove = self.row(self.face, "Remove Face", self.remove_face, leads_on=False)
        page.add(self.face)

        end = Adw.PreferencesGroup()
        self.row(end, "Turn Off PIN Sign-In", self.turn_off, "Also removes face unlock. Your password stays the same.")
        page.add(end)
        return page

    def switch(self, setting, title, subtitle):
        """One that makes face harder to fool, so only switching it off needs approval."""
        row = Adw.SwitchRow(title=title, subtitle=subtitle)
        row.changed = row.connect("notify::active", lambda *_: self.on_switch(row, setting))
        self.face.add(row)
        return row

    def row(self, group, title, action, subtitle="", leads_on=True):
        row = Adw.ActionRow(title=title, subtitle=subtitle, activatable=True)
        if leads_on:
            row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        row.connect("activated", lambda *_: action())
        group.add(row)
        return row

    def on_status(self, s):
        if s["result"] != "status":
            if s["message"] == NOT_RUNNING:
                self.begin("Tess service is not running", "Your password still works. Try restarting, or check "
                           "“systemctl status tessd”.", "Try Again", self.refresh)
            elif s.get("reason") == "state_unreadable":
                self.begin("PIN settings are damaged", "Your password still works. Starting over clears your PIN and face.",
                           "Start Over", self.start_over)
            else:
                self.begin("Tess cannot run", tpm_help(s["message"]), "Try Again", self.refresh)
            self.banner.set_revealed(False)
            return
        self.status = s
        if not s["enrolled"]:
            if home_needs_password():
                title = "Unlock your screen with a PIN"
                text = "Use your password at login for your encrypted home folder, and your PIN to unlock the screen."
            else:
                title = "Sign in with a PIN"
                text = "Use a PIN instead of your password. GNOME may still ask for your password to unlock the keyring."
            if s["face_available"] or s["face_models_missing"]:
                text += "\n\nYou can also set up face unlock afterwards."
            self.begin(title, text, "Set Up PIN", self.set_up_pin)
            self.banner.set_revealed(False)
            return
        self.stack.set_visible_child_name("settings")
        works = s["boot_state_ok"]
        problem = button = None
        if not works:
            problem = "PIN stopped working, likely after a system update. Your password still works."
            button = "Set New PIN"
        elif not connected():
            problem = f"PIN sign-in is off because PAM settings were edited. Reset with “sudo pam-auth-update {FORCE}”."
        self.banner.set_title(problem or "")
        self.banner.set_button_label(button)
        self.banner.set_revealed(problem is not None)
        if not works:
            pin = "Not working."
        elif not s["pin_available"]:
            pin = "Locked after too many wrong attempts. Use your password for now."
        elif not connected():
            pin = "Set up, but disabled in PAM."
        elif home_needs_password():
            pin = "On for screen unlock. Use your password at login."
        else:
            pin = "On for sign-in and screen unlock."
        if works and s["tpm_resettable"]:
            pin += " If your disk is not encrypted, a thief can reset the limit on wrong PINs."
        self.pin.set_description(pin)
        self.pin_row.set_title("Change PIN" if works else "Set New PIN")
        self.pin_row.set_subtitle("Use your password if you forgot it." if works else "")
        self.face_row.set_sensitive(not self.downloading)
        self.face.set_visible(s["face_available"] or s["face_models_missing"] or s["face_enrolled"])
        enrolled = s["face_enrolled"]
        self.face_row.set_title("Set Up Face Again" if enrolled else "Set Up Face")
        if self.downloading:
            about = "Downloading models..."
        elif s["face_models_missing"]:
            about = "Downloads 68\u00a0MB of face models"
        elif enrolled and not s["face_in_color"] and s["face_color_only"]:
            about = "Set up again with more light"
        elif enrolled and not s["face_in_color"]:
            about = "Head turn required (enrolled in low light)"
        else:
            about = ""
        self.face_row.set_subtitle(about)
        lock_screen = lock_screen_uses_face() if enrolled else None
        if not enrolled:
            face = "Not set up."
        elif s["face_note"]:
            face = f"Paused. {sentence(s['face_note'])}"
        elif lock_screen:
            face = "On for screen unlock."
        elif lock_screen is None:
            face = "Sign out and back in to use on the lock screen."
        else:
            face = "GNOME extension is off."
        self.face.set_description(face)
        self.turn.set_visible(enrolled and s["face_in_color"])
        self.color.set_visible(enrolled and (s["face_in_color"] or s["face_color_only"]))
        self.remove.set_visible(enrolled)
        self.set_switch(self.turn, s["face_always_turn"])
        self.set_switch(self.color, s["face_color_only"])

    def begin(self, title, text, button, action):
        self.start.set_title(title)
        self.start.set_description(text)
        self.start_button.set_label(button)
        self.start_action = action
        self.stack.set_visible_child_name("start")

    def toast(self, text):
        self.toasts.add_toast(Adw.Toast(title=text))
        self.refresh()

    # Actions

    def pin_form(self, title, text, button, done):
        Form(title, text, (("new_pin", "New PIN", "pin"), ("again", "Repeat New PIN", "pin")), button,
             lambda v: {"op": "set_pin", "user": USER, "pin": v["new_pin"]}, done).present(self)

    def set_up_pin(self):
        self.pin_form("Set Up PIN", f"{PIN_ADVICE} You will be asked for your password next.",
                      "Create PIN", lambda _: self.refresh(self.offer_face))

    def offer_face(self):
        s = self.status
        if not (s.get("face_available") or s.get("face_models_missing")) or s.get("face_enrolled"):
            return
        body = "Takes about 10 seconds. Your PIN still works."
        if s.get("face_models_missing"):
            body += " Downloads 68\u00a0MB of models first."
        ask = Adw.AlertDialog(heading="Set Up Face Unlock?", body=body,
                              default_response="yes", close_response="no")
        ask.add_response("no", "Not Now")
        ask.add_response("yes", "Set Up Face")
        ask.set_response_appearance("yes", Adw.ResponseAppearance.SUGGESTED)
        ask.connect("response", lambda _, answer: answer == "yes" and self.set_up_face())
        ask.present(self)

    def change_pin(self):
        if self.status["boot_state_ok"]:
            self.pin_form("Change PIN", f"{PIN_ADVICE} You will be asked for your current PIN or "
                          "password next.", "Change", lambda _: self.toast("PIN changed"))
        else:
            self.pin_form("Set New PIN", f"{PIN_ADVICE} You will be asked for your password next.",
                          "Set PIN", lambda _: self.toast("New PIN set"))

    def confirm(self, heading, body, button, request, done):
        ask = Adw.AlertDialog(heading=heading, body=body, default_response="cancel", close_response="cancel")
        ask.add_response("cancel", "Cancel")
        ask.add_response("yes", button)
        ask.set_response_appearance("yes", Adw.ResponseAppearance.DESTRUCTIVE)

        def answered(_, response):
            if response == "yes":
                Call({"op": request, "user": USER}, lambda a: self.toast(done if a["result"] == "ok" else sentence(a["message"])))
        ask.connect("response", answered)
        ask.present(self)

    def start_over(self):
        Call({"op": "turn_off", "user": USER}, lambda _: self.refresh())

    def turn_off(self):
        self.confirm("Turn Off PIN Sign-In?", "This removes your PIN and face. You will sign in with your password.", "Turn Off",
                     "turn_off", "PIN sign-in turned off")

    def set_up_face(self):
        if self.status.get("face_models_missing"):
            self.download_models()
        else:
            FaceForm(self, self.refresh).present(self)

    def download_models(self):
        """Not part of the package, because not all of them may be passed on freely. See docs/models.md."""
        def downloaded():
            if self.status.get("face_available"):
                self.set_up_face()
            else:
                self.toast("Models downloaded, but face unlock is unavailable")

        def finished(process, result):
            self.downloading = False
            _, _, errors = process.communicate_utf8_finish(result)
            if process.get_if_exited() and process.get_exit_status() == 0:
                self.refresh(downloaded)
            elif process.get_if_exited() and process.get_exit_status() in (126, 127):
                self.toast("Download cancelled")
            else:
                self.toast((errors.strip().splitlines() or ["Download failed"])[-1])
        if self.downloading:
            return
        try:
            process = Gio.Subprocess.new(["pkexec", FETCH_MODELS], Gio.SubprocessFlags.STDOUT_SILENCE | Gio.SubprocessFlags.STDERR_PIPE)
        except GLib.Error as e:
            self.toast(e.message)
            return
        self.downloading = True
        process.communicate_utf8_async(None, None, finished)
        self.refresh()

    def remove_face(self):
        self.confirm("Remove Face?", "You will need to set up your face again to use it.", "Remove", "face_remove",
                     "Face removed")

    def set_switch(self, row, on):
        with row.freeze_notify():
            row.handler_block(row.changed)
            row.set_active(on)
            row.handler_unblock(row.changed)

    def on_switch(self, row, setting):
        on = row.get_active()
        if on == self.status.get(f"face_{setting}"):
            return

        def answered(answer):
            row.set_sensitive(True)
            if answer["result"] == "ok":
                self.refresh()
            else:
                self.set_switch(row, not on)
                if answer["message"]:
                    self.toast(sentence(answer["message"]))
        row.set_sensitive(False)
        if not on:
            self.set_switch(row, True)  # Follows once that is approved.
        (Call if on else Approved)({"op": "face_settings", "user": USER, setting: on}, answered)


class App(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP)
        about = Gio.SimpleAction.new("about", None)
        about.connect("activate", lambda *_: self.about())
        self.add_action(about)

    def about(self):
        about = Adw.AboutDialog(application_name="Tess", application_icon=APP, version=version(), developer_name="Adam Hassan",
                                website=WEBSITE, issue_url=f"{WEBSITE}/issues", license_type=Gtk.License.MIT_X11,
                                comments="Sign in with a TPM-backed PIN and unlock the screen with your face.")
        about.present(self.props.active_window)

    def do_activate(self):
        add_css()
        (self.props.active_window or Window(self)).present()


if __name__ == "__main__":
    Gdk.set_allowed_backends("wayland,x11,*")
    App().run()
