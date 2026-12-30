// Face, PIN or password: the ways to unlock, below the name on GNOME's own unlock prompt.
//
// GNOME keeps its one field and its one conversation with PAM, which accepts either. This only shows them
// differently, and sends the PIN off after its last digit. If anything here is missing, GNOME's field is
// still there and works.

import Atk from 'gi://Atk';
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import St from 'gi://St';

export const SERVICE = 'gdm-tess-face';
export const LOOKING = 'Looking for you';
const SOCKET = '/run/tess/tessd.sock';

// After the last digit of the PIN. Whoever goes on typing has a password that starts with digits.
const GRACE_MS = 200;
// After so many wrong PINs in a row, only Enter sends the next one.
const MAX_WRONG = 3;

const AVATAR = 160;
const RING = 184;

// What tessd said last, if a PIN is set up, so that a new prompt looks right at once.
let known = null;
// How this person unlocked last: whether with their face, and what they typed the last time they did. Kept in a file, so that
// it is still known after signing out.
let last = {face: true, typed: 'pin'};
// PINs sent since the screen was last unlocked. Each counts as wrong until then, because whoever closes the prompt early
// never hears that it was.
let wrongPins = 0;

export function remember(status) {
    known = status?.result === 'status' && status.enrolled ? status : null;
}

const lastFile = () => GLib.build_filenamev([GLib.get_user_state_dir(), 'tess', 'last-unlock.json']);

export function recall() {
    last = {face: true, typed: 'pin'};
    try {
        const {face, typed} = JSON.parse(new TextDecoder().decode(GLib.file_get_contents(lastFile())[1]));
        last = {face: face !== false, typed: typed === 'password' ? 'password' : 'pin'};
    } catch {
        // There is none yet, or it is damaged.
    }
}

function keep(change) {
    const now = {...last, ...change};
    if (now.face === last.face && now.typed === last.typed)
        return;
    last = now;
    const file = Gio.File.new_for_path(lastFile());
    GLib.mkdir_with_parents(GLib.path_get_dirname(lastFile()), 0o700);
    file.replace_contents_bytes_async(new GLib.Bytes(new TextEncoder().encode(JSON.stringify(last))), null, false,
        Gio.FileCreateFlags.PRIVATE, null, (_, result) => {
            try {
                file.replace_contents_finish(result);
            } catch (e) {
                logError(e);
            }
        });
}

const sentence = text => text.charAt(0).toUpperCase() + text.slice(1);

export const startsWithFace = () => last.face;

export class FaceControl {
    constructor() {
        this.cancellable = new Gio.Cancellable();
        this.connection = null;
    }

    close() {
        const connection = this.connection;
        this.connection = null;
        try {
            connection?.get_socket().close();
        } catch {
            try {
                connection?.close(null);
            } catch (e) {
                logError(e);
            }
        } finally {
            this.cancellable.cancel();
        }
    }
}

// A control holds its connection after the reply. It can be closed even before the reply arrives.
export function ask(op, control = null) {
    return new Promise(resolve => {
        const request = JSON.stringify({op, user: GLib.get_user_name(), service: SERVICE});
        const address = Gio.UnixSocketAddress.new(SOCKET);
        const cancellable = control?.cancellable ?? null;
        new Gio.SocketClient({timeout: 3}).connect_async(address, cancellable, (client, result) => {
            let connection;
            const finish = answer => {
                try {
                    if (!control)
                        connection?.close(null);
                    else if (answer?.result !== 'ok')
                        control.close();
                } catch (e) {
                    logError(e);
                }
                resolve(answer);
            };
            try {
                connection = client.connect_finish(result);
                if (control)
                    control.connection = connection;
                if (cancellable?.is_cancelled()) {
                    finish(null);
                    return;
                }
                connection.get_output_stream().write_all(`${request}\n`, cancellable);
                const input = new Gio.DataInputStream({base_stream: connection.get_input_stream(), close_base_stream: false});
                input.read_line_async(GLib.PRIORITY_DEFAULT, cancellable, (stream, done) => {
                    let answer = null;
                    try {
                        const [line] = stream.read_line_finish_utf8(done);
                        answer = JSON.parse(line);
                    } catch {
                        // Closed or timed out.
                    }
                    finish(answer);
                });
            } catch {
                finish(null);
            }
        });
    });
}

// Around the picture of the user. Turns while the camera looks.
const Ring = GObject.registerClass(
class TessRing extends St.Widget {
    _init() {
        const {scaleFactor} = St.ThemeContext.get_for_stage(global.stage);
        super._init({
            layout_manager: new Clutter.BinLayout(),
            width: RING * scaleFactor,
            height: RING * scaleFactor,
            opacity: 0,
        });
        this._arc = this._circle(1, 0.21);
        this._circle(0.16, 1);
    }

    _circle(alpha, part) {
        const area = new St.DrawingArea({x_expand: true, y_expand: true});
        area.set_pivot_point(0.5, 0.5);
        area.connect('repaint', () => {
            const cr = area.get_context();
            const [size] = area.get_surface_size();
            const width = size * 4 / RING;
            cr.setLineWidth(width);
            cr.setSourceRGBA(1, 1, 1, alpha);
            cr.arc(size / 2, size / 2, (size - width) / 2, 0, 2 * Math.PI * part);
            cr.stroke();
            cr.$dispose();
        });
        this.add_child(area);
        return area;
    }

    look(on) {
        this.ease({opacity: on ? 255 : 0, duration: 250, mode: Clutter.AnimationMode.EASE_OUT_QUAD});
        this._arc.remove_all_transitions();
        this._arc.rotation_angle_z = 0;
        if (on) {
            this._arc.ease({
                rotation_angle_z: 360,
                duration: 1500,
                mode: Clutter.AnimationMode.LINEAR,
                repeatCount: -1,
            });
        }
    }
});

export class Ways {
    constructor(prompt, faceIcon) {
        this._prompt = prompt;
        this._verifier = prompt._userVerifier;
        this._way = null;
        // PAM asks for something else, such as a code from a phone. That gets GNOME's plain field.
        this.foreign = false;
        // PAM asks for the PIN. Only that question gets a PIN without Enter.
        this._pinAsked = false;
        // Whoever typed something in this prompt, chose to, or did so last time, does not want face to start by itself.
        this.touched = false;
        // Someone typed or chose in this prompt, so nothing else is chosen for them.
        this._picked = false;
        // Why face cannot be used, while the note says so.
        this._why = '';
        this._timer = 0;

        this._note = new St.Label({
            style_class: 'login-dialog-message tess-note',
            x_align: Clutter.ActorAlign.CENTER,
            x_expand: true,
            visible: false,
        });
        this._note.clutter_text.line_wrap = true;
        this._row = new St.BoxLayout({
            style_class: 'tess-ways',
            x_align: Clutter.ActorAlign.CENTER,
            visible: false,
        });
        this._buttons = {
            face: this._button('face', 'Face', {gicon: faceIcon}),
            pin: this._button('pin', 'PIN', {icon_name: 'input-dialpad-symbolic'}),
            password: this._button('password', 'Password', {icon_name: 'dialog-password-symbolic'}),
        };
        prompt.insert_child_above(this._note, prompt._timedLoginIndicator);
        prompt.insert_child_below(this._row, prompt._message);

        for (const entry of [prompt._passwordEntry, prompt._textEntry]) {
            entry.clutter_text.connectObject(
                'text-changed', () => this._onText(entry),
                'key-press-event', (_, event) => this._onKey(event), this._note);
        }
        this._note.connect('destroy', () => this._stopTimer());
        this._note.connect('notify::allocation', () => this._place());
        prompt._mainBox.connectObject('notify::allocation', () => this._place(), this._note);
        this._verifier.tessWays = this;
    }

    // Back to GNOME's own prompt.
    destroy() {
        this._shown = false;
        this._present();
        this._ring?.look(false);
        this._row.destroy();
        this._note.destroy();
        this._verifier.tessWays = null;
        this._prompt.tessWays = null;
    }

    _button(way, name, icon) {
        const content = new St.BoxLayout({
            style_class: 'tess-way-content',
            orientation: Clutter.Orientation.VERTICAL,
        });
        content.add_child(new St.Icon({
            ...icon,
            style_class: 'tess-way-icon',
            x_align: Clutter.ActorAlign.CENTER,
        }));
        const label = new St.Label({text: name, x_align: Clutter.ActorAlign.CENTER});
        content.add_child(label);
        const button = new St.Button({
            style_class: 'tess-way',
            child: content,
            can_focus: true,
            accessible_role: Atk.Role.RADIO_BUTTON,
            label_actor: label,
        });
        button.tessLabel = label;
        button.connect('clicked', () => this._pick(way));
        this._row.add_child(button);
        return button;
    }

    get typed() {
        return this._prompt._entry.text !== '';
    }

    // What to say to someone who types.
    get _hint() {
        const waits = this._way === 'pin' && this.typed && this._prompt._entry.reactive && wrongPins >= MAX_WRONG;
        return waits ? 'Press Enter to unlock.' : '';
    }

    // Whether it says itself what was wrong.
    get explains() {
        return !!this._active && !!this._tried;
    }

    get _active() {
        return this._shown && !this.foreign;
    }

    _can(way) {
        return this._buttons[way].visible && this._buttons[way].reactive;
    }

    _allow(way, yes) {
        this._buttons[way].set({reactive: yes, can_focus: yes});
        if (yes)
            this._buttons[way].remove_style_pseudo_class('insensitive');
        else
            this._buttons[way].add_style_pseudo_class('insensitive');
    }

    // A new prompt.
    begin() {
        this._stopTimer();
        this._way = null;
        this._tried = null;
        this.foreign = false;
        this._pinAsked = false;
        this.touched = this.typed || !last.face;
        this._picked = false;
        this.say('');
        this._addRing();
        this._apply();
        this._refresh().catch(logError);
    }

    // Whether the prompt is still there. If not, what tessd said may be older than what the next prompt knows.
    async _refresh() {
        const status = await ask('status');
        if (this._prompt.tessWays !== this)
            return false;
        remember(status);
        this._apply();
        return true;
    }

    _apply() {
        this._shown = known !== null;
        if (known) {
            this._buttons.face.visible = known.face_enrolled;
            this._allow('face', known.face_ready);
            // tessd takes no PIN for a session that is not at the computer, and gives no length.
            this._allow('pin', known.boot_state_ok && known.pin_available && known.pin_length > 0);
            if (this._way === null)
                this.choose(this._first());
            else if (!this._can(this._way) || !this._picked && this._way === 'password' && this._toType() === 'pin')
                this.choose(this._toType());
            // The last prompt knew less, and the camera looks already.
            else if (this._looking && !this.touched && this._way !== 'face' && this._can('face'))
                this.choose('face');
            const why = sentence(known.face_enrolled && !known.face_ready && known.face_note || '');
            if (['', this._why].includes(this._note.text) && this._note.text !== why)
                this.say(why || this._hint);
            this._why = this._note.text === why ? why : '';
        }
        this._present();
        if (this.typed)
            this._onText(this._prompt._entry);
    }

    _first() {
        return this._can('face') && !this.touched ? 'face' : this._toType();
    }

    _toType() {
        return this._can('pin') && last.typed === 'pin' ? 'pin' : 'password';
    }

    choose(way) {
        this._stopTimer();
        this._way = way;
        for (const [name, button] of Object.entries(this._buttons)) {
            button.checked = name === way;
            if (name === way)
                button.add_style_pseudo_class('checked');
            else
                button.remove_style_pseudo_class('checked');
        }
        if (way === 'face')
            this._prompt._entry.text = '';
        this.say(this._hint);
        this._present();
        this._prompt._entry.grab_key_focus();
    }

    // With face, the field stays where it is and keeps the keyboard, but cannot be seen. What the camera has to
    // say takes its place.
    _present() {
        const {_passwordEntry: password, _textEntry: text} = this._prompt;
        const face = this._active && this._way === 'face';
        password.opacity = text.opacity = face ? 0 : 255;
        if (this._active && !face)
            password.hint_text = this._way === 'pin' ? 'PIN' : 'Password';
        const focus = global.stage.key_focus;
        if (!this._active && focus && this._row.contains(focus))
            this._prompt._entry.grab_key_focus();
        this._row.visible = this._active;
        this._note.visible = this._active;
        this._place();
    }

    // An actor that waits to be placed again says that its y is 0. If it then stays where it was, nobody hears of that.
    _place() {
        const middle = actor => {
            const box = actor.get_allocation_box();
            return (box.y1 + box.y2) / 2;
        };
        const face = this._active && this._way === 'face';
        const up = face ? middle(this._prompt._mainBox) - middle(this._note) : 0;
        // Neither has a place yet.
        this._note.translation_y = Number.isFinite(up) ? up : 0;
    }

    // PAM asks. GNOME sets its own hint each time. What was typed before the question is looked at again.
    asks(foreign, pin) {
        this.foreign = foreign;
        this._pinAsked = pin;
        if (foreign)
            this._stopTimer();
        this._present();
        if (!foreign && this.typed)
            this._onText(this._prompt._entry);
    }

    say(text, bad = false) {
        const before = this._note.text;
        this._note.text = sentence(text);
        if (bad)
            this._note.add_style_class_name('tess-bad');
        else
            this._note.remove_style_class_name('tess-bad');
        if (text && this._note.text !== before && text !== LOOKING)
            this._note.get_accessible().emit('notification', this._note.text, Atk.Live.POLITE);
    }

    _onText(entry) {
        if (entry !== this._prompt._entry)
            return;
        this._stopTimer();
        const {text} = entry;
        if (text === '')
            return;
        this.touched = this._picked = true;
        // The rest of a PIN must not end up in a window behind the lock screen.
        this._verifier.tessStop?.();
        if (!this._active)
            return;
        if (this._way === 'face')
            this.choose(/^\d+$/.test(text) ? this._toType() : 'password');
        if (this._way === 'pin' && (/\D/.test(text) || text.length > known.pin_length))
            this.choose('password');
        this.say(this._hint);
        if (this._way === 'pin' && text.length === known.pin_length && wrongPins < MAX_WRONG)
            this._submitSoon(text);
    }

    _submitSoon(text) {
        this._timer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, GRACE_MS, () => {
            this._timer = 0;
            const entry = this._prompt._entry;
            // Before PAM asks, GNOME would keep it for whatever is asked first.
            const asked = this._pinAsked && this._prompt._queryingService;
            if (this._active && asked && this._way === 'pin' && entry?.reactive && entry.text === text)
                entry.clutter_text.activate();
            return GLib.SOURCE_REMOVE;
        });
    }

    _stopTimer() {
        if (this._timer)
            GLib.source_remove(this._timer);
        this._timer = 0;
    }

    _onKey(event) {
        if (!this._active || this.typed)
            return Clutter.EVENT_PROPAGATE;
        switch (event.get_key_symbol()) {
        case Clutter.KEY_Return:
        case Clutter.KEY_KP_Enter:
        case Clutter.KEY_ISO_Enter:
            // Nothing to send. PAM would count it as a wrong password.
            if (this._way === 'face')
                this._lookAgain();
            return Clutter.EVENT_STOP;
        case Clutter.KEY_space:
            return this._way === 'face' ? Clutter.EVENT_STOP : Clutter.EVENT_PROPAGATE;
        case Clutter.KEY_Left:
            this._step(-1);
            return Clutter.EVENT_STOP;
        case Clutter.KEY_Right:
            this._step(1);
            return Clutter.EVENT_STOP;
        }
        return Clutter.EVENT_PROPAGATE;
    }

    _step(by) {
        const ways = Object.keys(this._buttons).filter(way => this._can(way));
        this._pick(ways[(ways.indexOf(this._way) + by + ways.length) % ways.length]);
    }

    // The user chose. PIN or password stops face, just as typing does.
    _pick(way) {
        this.choose(way);
        this._picked = true;
        this.touched = way !== 'face';
        if (way === 'face')
            this._lookAgain();
        else
            this._verifier.tessStop?.();
    }

    // The prompt sent off what was typed.
    sent() {
        this._stopTimer();
        this._tried = this._active ? this._way : null;
        if (this._tried === 'pin')
            wrongPins++;
    }

    failed() {
        this._stopTimer();
        const tried = this._tried;
        this._tried = null;
        if (!this._active || !tried)
            return;
        const wrongPin = wrongPins < MAX_WRONG ? 'Wrong PIN. Try again.' : 'Wrong PIN. Try again, then press Enter.';
        this.say(tried === 'pin' ? wrongPin : 'Wrong password. Try again.', true);
        this._refresh().then(here => {
            if (here && this._active && tried === 'pin' && known.boot_state_ok && !known.pin_available)
                this.say('Too many wrong PINs. Use your password for now.', true);
        }).catch(logError);
    }

    succeeded(service) {
        wrongPins = 0;
        // Whatever kept face from being used, this may have changed it.
        if (known)
            known = {...known, face_note: null};
        if (service === SERVICE) {
            keep({face: true});
        } else if (this._active && this._tried) {
            // What was needed because the other is off for now does not say what they like.
            keep({
                face: last.face && !this._can('face'),
                typed: this._tried === 'pin' || this._can('pin') ? this._tried : last.typed,
            });
        }
    }

    // The camera

    _lookAgain() {
        if (!this._looking)
            this._verifier.tessLook?.();
    }

    looking(on) {
        this._looking = on;
        this._ring?.look(on);
        this._buttons.face.tessLabel.text = 'Face';
    }

    faceSays(text) {
        if (this._active && (this._way === 'face' || text !== LOOKING))
            this.say(text);
    }

    // It gave up for now.
    faceDone(text) {
        this.looking(false);
        if (!this._active || this._way !== 'face')
            return;
        this._buttons.face.tessLabel.text = 'Try again';
        this.say(!text || text === LOOKING ? "Couldn't recognize you" : text);
    }

    // It cannot be used now, for example because the PIN is due.
    faceOff(why) {
        this.looking(false);
        this._allow('face', false);
        if (!this._active)
            return;
        if (this._way === 'face')
            this.choose(this._toType());
        if (why && why !== LOOKING)
            this.say(why);
    }

    _addRing() {
        const widget = this._prompt._userWell.get_child();
        const avatar = widget?._avatar;
        this._ring = null;
        if (!avatar || avatar.get_parent() !== widget || avatar.width > AVATAR * 4)
            return;
        const holder = new St.Widget({
            layout_manager: new Clutter.BinLayout(),
            x_align: Clutter.ActorAlign.CENTER,
        });
        widget.replace_child(avatar, holder);
        avatar.set({
            x_align: Clutter.ActorAlign.CENTER,
            y_align: Clutter.ActorAlign.CENTER,
            x_expand: true,
            y_expand: true,
        });
        holder.add_child(avatar);
        const ring = new Ring();
        holder.add_child(ring);
        ring.connect('destroy', () => {
            if (this._ring === ring)
                this._ring = null;
        });
        this._ring = ring;
        ring.look(!!this._looking);
    }
}
