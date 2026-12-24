#!/usr/bin/python3
"""Settings for tess: set up and change the PIN, and set up your face.

Everything is decided by tessd, which asks for the PIN or password before anything that matters. This
window only passes on what is typed and shows the answers."""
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
USER = GLib.get_user_name()
EXTENSION = "tess-face@adamkadaban.github.io"
FORCE = "\u2060".join("--force")  # word joiners, or a line may break after the hyphens
PIN_MIN, PIN_MAX = 4, 16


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
        return ("This computer's security chip (TPM 2.0) is missing or switched off. Look for “TPM”, “PTT” or “fTPM” in the firmware "
                "settings and switch it on.")
    return f"The security chip (TPM) did not cooperate. {sentence(message)}"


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


class Form(Adw.Dialog):
    """A few secrets to type, one button, and whatever is wrong with them."""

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
        box.append(rows)
        self.problem = label("", xalign=0.5, justify=Gtk.Justification.CENTER)
        box.append(self.problem)
        self.button = Gtk.Button(label=button, halign=Gtk.Align.CENTER, width_request=180,
                                 css_classes=["pill", "suggested-action"])
        self.button.connect("clicked", lambda *_: self.submit())
        box.append(self.button)
        page.set_content(box)
        self.set_child(page)
        self.set_focus(next(iter(self.fields.values())))
        self.check()

    def values(self):
        return {k: row.get_text() for k, row in self.fields.items()}

    def wrong(self):
        """What keeps the button off, and whether to say so already."""
        v = self.values()
        if "new_pin" in v:
            pin, again = v["new_pin"], v["again"]
            if pin and not (pin.isascii() and pin.isdigit()):
                return "A PIN has only the digits 0 to 9.", True
            if len(pin) > PIN_MAX:
                return f"At most {PIN_MAX} digits.", True
            if len(pin) < PIN_MIN:
                return f"At least {PIN_MIN} digits.", bool(pin)
            if pin != again:
                return "The two PINs are different.", len(again) >= len(pin)
        return ("", True) if all(v.values()) else ("Something is still empty.", False)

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
        self.problem.set_label("Checking")
        self.running = self.ask()

    def ask(self):
        return Call(self.request(self.values()), self.on_answer)

    def on_answer(self, answer):
        self.running = None
        if answer["result"] in ("denied", "error"):
            self.check()
            self.problem.set_css_classes(["bad"])
            text = sentence(answer["message"])
            self.problem.set_label(text)
            self.announce(text, Gtk.AccessibleAnnouncementPriority.HIGH)
            return
        for row in self.fields.values():
            row.set_text("")
        self.close()
        self.done(answer)


class FaceForm(Form):
    """Asks for the PIN and starts the camera. Hands over to FaceSetup once tessd accepted the PIN."""

    def __init__(self, parent, done):
        super().__init__("Set Up Face", "Face is quick, but weaker than your PIN: a carefully made picture of you may get past it. "
                         "Tess keeps measurements of your face on this computer, and no pictures.", (("token", "PIN or Password", "password"),), "Turn On Camera", None, None)
        self.parent, self.after = parent, done

    def ask(self):
        return Call({"op": "face_enroll", "user": USER, "token": self.values()["token"], "samples": 8, "pictures": True},
                    self.on_answer, self.on_accepted, timeout=60)

    def on_accepted(self, message, pixels):
        call, self.running = self.running, None
        self.fields["token"].set_text("")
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
            self.say("That did not work", enroll_error(answer["message"]), "bad")
            self.offer("Try Again", self.again, True)
            return
        missing = self.guide.missing()
        self.mirror.done = not missing
        self.mirror.symbol("object-select-symbolic", None if missing else "good")
        if enable_extension():
            text = "Lock the screen and look at the camera to try it. Your PIN keeps working."
        else:
            text = "Sign out and back in once, so that the lock screen can use it. Your PIN keeps working."
        self.say("Your face is set up", text, "good")
        self.offer("Done", self.close, True)
        self.done()

    def again(self):
        # tessd wants the PIN each time, and this window does not remember it.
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
        self.turn = Adw.SwitchRow(title="Always Ask for a Head Turn")
        self.turn.set_subtitle("Slower, and harder to fool with a picture of you. Otherwise only when it is too dark to see you in "
                               "color, or you look different.")
        self.turn_changed = self.turn.connect("notify::active", lambda *_: self.on_turn())
        self.face.add(self.turn)
        self.remove = self.row(self.face, "Remove Face", self.remove_face, leads_on=False)
        page.add(self.face)

        end = Adw.PreferencesGroup()
        self.row(end, "Turn Off PIN Sign-In", self.turn_off, "Also turns off face unlock. Your password stays the same.")
        page.add(end)
        return page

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
                self.begin("The sign-in service is off", "You can still use your password. Restart the computer if this stays. The "
                           "command “systemctl status tessd” shows what is wrong.", "Try Again", self.refresh)
            elif s.get("reason") == "state_unreadable":
                self.begin("Your PIN settings are damaged", "Your password still works. Starting over removes your PIN and face "
                           "right away, so that you can set them up again.", "Start Over", self.start_over)
            else:
                self.begin("Tess cannot work here yet", tpm_help(s["message"]), "Try Again", self.refresh)
            self.banner.set_revealed(False)
            return
        self.status = s
        if not s["enrolled"]:
            text = "Quicker to type than your password, and it only works on this computer: its security chip checks the PIN and " \
                   "blocks guessing."
            if s["face_available"] or s["face_models_missing"]:
                text += "\n\nAfter that, you can also set up your face to unlock the screen."
            title = "Sign in with a PIN"
            if home_needs_password():
                title = "Unlock your screen with a PIN"
                text = "Your files may be locked with your password. To be safe, keep using the password at the login screen, and " \
                       "the PIN to unlock the screen afterwards.\n\n" + text
            self.begin(title, text, "Set Up PIN", self.set_up_pin)
            self.banner.set_revealed(False)
            return
        self.stack.set_visible_child_name("settings")
        works = s["boot_state_ok"]
        stale = s["password_changed"]
        problem = button = None
        if stale:
            problem = "Your login password was changed outside Tess, for example by an administrator. The PIN still belongs to the " \
                      "old one. If you no longer know that, the PIN may be the only way to open your saved passwords, so keep it."
        elif not works:
            problem = "Your PIN stopped working, probably because an update changed how this computer starts. Your password and " \
                      "saved passwords are fine."
            button = "Set New PIN"
        elif not connected():
            problem = "Your PIN is not used, because the sign-in settings were edited by hand. Keep using your password. An " \
                      f"administrator can run “sudo pam-auth-update {FORCE}”, which replaces those edits."
        self.banner.set_title(problem or "")
        self.banner.set_button_label(button)
        self.banner.set_revealed(problem is not None)
        if not works:
            pin = "Not working."
        elif not s["pin_available"]:
            pin = "Paused after too many wrong tries. Use your password; the security chip allows the PIN again after a while."
        elif not connected():
            pin = "Set up, but not used."
        elif stale:
            pin = "On, with your old password."
        elif home_needs_password():
            pin = "On. Use it to unlock the screen. At the login screen, use your password, or your files may stay locked."
        else:
            pin = "On. Signs you in, unlocks the screen and opens your saved passwords."
        self.pin.set_description(pin)
        self.pin_row.set_title("Change PIN" if works else "Set New PIN")
        self.pin_row.set_sensitive(not stale)
        if stale:
            how = "First turn PIN sign-in off, then set it up again."
        elif works:
            how = "Forgot it? You only need your login password."
        else:
            how = ""
        self.pin_row.set_subtitle(how)
        self.face_row.set_sensitive(not self.downloading)
        self.face.set_visible(s["face_available"] or s["face_models_missing"] or s["face_enrolled"])
        enrolled = s["face_enrolled"]
        self.face_row.set_title("Set Up Face Again" if enrolled else "Set Up Face")
        if self.downloading:
            about = "Downloading"
        elif s["face_models_missing"]:
            about = "Downloads the recognition models first (68 MB)"
        elif enrolled and not s["face_in_color"]:
            about = "It was too dark for color last time, so face always asks for a head turn"
        else:
            about = ""
        self.face_row.set_subtitle(about)
        lock_screen = lock_screen_uses_face() if enrolled else None
        if not enrolled:
            face = "Not set up. Unlocks the screen when you look at the camera."
        elif s["face_note"]:
            face = f"Paused. {sentence(s['face_note'])}"
        elif lock_screen:
            face = "On. Unlocks the screen when you look at the camera."
        elif lock_screen is None:
            face = "Set up. Sign out and back in once to use it at the lock screen."
        else:
            face = "Set up, but its GNOME extension is off, so the lock screen does not use it."
        self.face.set_description(face)
        self.turn.set_visible(enrolled and s["face_in_color"])
        self.remove.set_visible(enrolled)
        self.set_turn(s["face_always_turn"])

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
        Form(title, text, (("password", "Login Password", "password"), ("new_pin", "New PIN", "pin"), ("again", "Repeat PIN", "pin")),
             button, lambda v: {"op": "set_pin", "user": USER, "password": v["password"], "pin": v["new_pin"]}, done).present(self)

    def set_up_pin(self):
        self.pin_form("Set Up PIN", f"Choose a PIN of {PIN_MIN} to {PIN_MAX} digits. Your password keeps working.", "Create PIN",
                      lambda _: self.refresh(self.offer_face))

    def offer_face(self):
        s = self.status
        if not (s.get("face_available") or s.get("face_models_missing")) or s.get("face_enrolled"):
            return
        body = "It takes about ten seconds. Your PIN keeps working."
        if s.get("face_models_missing"):
            body += " Tess first downloads the recognition models (68 MB)."
        ask = Adw.AlertDialog(heading="Unlock With Your Face Too?", body=body,
                              default_response="yes", close_response="no")
        ask.add_response("no", "Not Now")
        ask.add_response("yes", "Set Up Face")
        ask.set_response_appearance("yes", Adw.ResponseAppearance.SUGGESTED)
        ask.connect("response", lambda _, answer: answer == "yes" and self.set_up_face())
        ask.present(self)

    def change_pin(self):
        if self.status["boot_state_ok"]:
            self.pin_form("Change PIN", "You do not need the old PIN.", "Change", lambda _: self.toast("PIN changed"))
        else:
            self.pin_form("Set New PIN", "The old PIN no longer works.", "Set PIN", lambda _: self.toast("Your PIN works again"))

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
        text = "Your PIN and face are removed. You sign in with your password again."
        if self.status["password_changed"]:
            text += "\n\nDo you still know your old password? If not, choose Cancel. The PIN may be the only way to open your " \
                    "saved passwords."
        self.confirm("Turn Off PIN Sign-In?", text, "Turn Off", "turn_off", "PIN sign-in is off")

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
                self.toast("The models are here, but face is still not available")

        def finished(process, result):
            self.downloading = False
            _, _, errors = process.communicate_utf8_finish(result)
            if process.get_if_exited() and process.get_exit_status() == 0:
                self.refresh(downloaded)
            elif process.get_if_exited() and process.get_exit_status() in (126, 127):
                self.toast("Nothing was downloaded, because that needs an administrator")
            else:
                self.toast((errors.strip().splitlines() or ["The download failed"])[-1])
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
        self.confirm("Remove Face?", "To unlock with your face again, you will need to set it up again.", "Remove", "face_remove",
                     "Face removed")

    def set_turn(self, on):
        with self.turn.freeze_notify():
            self.turn.handler_block(self.turn_changed)
            self.turn.set_active(on)
            self.turn.handler_unblock(self.turn_changed)

    def on_turn(self):
        on = self.turn.get_active()
        if on == self.status.get("face_always_turn"):
            return
        ask = {"op": "face_settings", "user": USER, "always_turn": on}
        if on:
            def saved(answer):
                self.turn.set_sensitive(True)
                self.toast("Face now always asks for a head turn" if answer["result"] == "ok" else sentence(answer["message"]))
            self.turn.set_sensitive(False)
            Call(ask, saved)
            return
        # Making face easier to fool needs the PIN. The switch follows once that worked.
        self.set_turn(True)
        Form("Head Turn Only When Needed", "Face then asks for a head turn only if the color camera cannot confirm that it is you.",
             (("token", "PIN or Password", "password"),), "Confirm", lambda v: {**ask, "token": v["token"]},
             lambda _: self.toast("Face asks for a head turn only when needed")).present(self)


class App(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP)
        about = Gio.SimpleAction.new("about", None)
        about.connect("activate", lambda *_: self.about())
        self.add_action(about)

    def about(self):
        about = Adw.AboutDialog(application_name="Tess", application_icon=APP, version=version(), developer_name="Adam Hassan",
                                website=WEBSITE, issue_url=f"{WEBSITE}/issues", license_type=Gtk.License.MIT_X11,
                                comments="Sign in with a PIN that this computer's security chip checks, and unlock the screen with your "
                                         "face.")
        about.present(self.props.active_window)

    def do_activate(self):
        add_css()
        (self.props.active_window or Window(self)).present()


if __name__ == "__main__":
    Gdk.set_allowed_backends("wayland,x11,*")
    App().run()
