// Face at the lock screen, next to the PIN field.
//
// GNOME already runs a fingerprint reader next to the password. This does the same with the PAM
// service gdm-tess-face. Looking at the camera unlocks; typing stops the camera, so that the rest of a
// PIN cannot end up in a window behind the lock screen. All decisions are made by tessd; this only
// starts the service and shows what it says.
//
// "unlock-dialog" is needed in session-modes because the lock screen is where all of this happens.

import Atk from 'gi://Atk';
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import St from 'gi://St';

import * as AuthPrompt from 'resource:///org/gnome/shell/gdm/authPrompt.js';
import * as Batch from 'resource:///org/gnome/shell/gdm/batch.js';
import * as GdmUtil from 'resource:///org/gnome/shell/gdm/util.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {Extension, InjectionManager} from 'resource:///org/gnome/shell/extensions/extension.js';

const SERVICE = 'gdm-tess-face';
const SOCKET = '/run/tess/tessd.sock';
// How often to look each time the prompt opens, so that the camera does not stay on for nobody.
const ROUNDS = 3;
const PAUSE_MS = 1800;
const LOOKING = 'Looking for you';

const FaceRow = GObject.registerClass(
class TessFaceRow extends St.BoxLayout {
    _init(gicon) {
        super._init({
            style_class: 'tess-face login-dialog-message',
            x_align: Clutter.ActorAlign.CENTER,
            x_expand: true,
            visible: false,
        });
        this._icon = new St.Icon({gicon, y_align: Clutter.ActorAlign.CENTER});
        this._label = new St.Label({y_align: Clutter.ActorAlign.CENTER});
        this.add_child(this._icon);
        this.add_child(this._label);
        this.label_actor = this._label;
    }

    get text() {
        return this._label.text;
    }

    rest() {
        this._icon.remove_all_transitions();
        this._icon.opacity = 255;
    }

    say(text) {
        const before = this.visible ? this._label.text : '';
        this._label.text = text.charAt(0).toUpperCase() + text.slice(1);
        this.visible = true;
        if (this._label.text !== before && text !== LOOKING)
            this._label.get_accessible().emit('notification', this._label.text, Atk.Live.POLITE);
        this.rest();
        this._icon.ease({
            opacity: 90,
            duration: 700,
            mode: Clutter.AnimationMode.EASE_IN_OUT_SINE,
            repeatCount: -1,
            autoReverse: true,
        });
    }
});

// One request to tessd. Resolves to its answer, or to null if there is none.
function ask(op) {
    return new Promise(resolve => {
        const request = JSON.stringify({op, user: GLib.get_user_name(), service: SERVICE});
        const address = Gio.UnixSocketAddress.new(SOCKET);
        new Gio.SocketClient({timeout: 3}).connect_async(address, null, (client, result) => {
            try {
                const connection = client.connect_finish(result);
                connection.get_output_stream().write_all(`${request}\n`, null);
                const input = new Gio.DataInputStream({base_stream: connection.get_input_stream()});
                input.read_line_async(GLib.PRIORITY_DEFAULT, null, (stream, done) => {
                    try {
                        const [line] = stream.read_line_finish_utf8(done);
                        resolve(JSON.parse(line));
                    } catch {
                        resolve(null);
                    }
                    connection.close(null);
                });
            } catch {
                resolve(null);
            }
        });
    });
}

function addRow(prompt, icon) {
    if (!prompt._tessRow) {
        const verifier = prompt._userVerifier;
        const entries = [prompt._passwordEntry, prompt._textEntry].map(entry => entry.clutter_text);
        const row = new FaceRow(icon);
        prompt.insert_child_above(row, prompt._mainBox);
        row.connect('destroy', () => (verifier.tessRow = null));
        for (const entry of entries) {
            entry.connect('text-changed', () => {
                if (entry.text !== '')
                    verifier.tessStop?.();
            });
        }
        verifier.tessTyped = () => entries.some(entry => entry.text !== '');
        verifier.tessRow = row;
        prompt._tessRow = row;
    }
    prompt._tessRow.hide();
}

export default class TessFaceExtension extends Extension {
    enable() {
        const icon = Gio.icon_new_for_string(`${this.path}/face-symbolic.svg`);
        this._injections = new InjectionManager();
        this._patchPrompt(icon);
        this._patchVerifier();
        this._patchShield();
    }

    disable() {
        this._injections.clear();
        this._injections = null;
    }

    _patchPrompt(icon) {
        this._injections.overrideMethod(AuthPrompt.AuthPrompt.prototype, 'begin', begin => function (...args) {
            // Whatever happens here, the prompt for the PIN has to open.
            try {
                addRow(this, icon);
            } catch (e) {
                logError(e);
            }
            begin.apply(this, args);
        });
    }

    _patchVerifier() {
        const verifier = GdmUtil.ShellUserVerifier.prototype;
        const override = (name, make) => this._injections.overrideMethod(verifier, name, make);

        override('_beginVerification', begin => function () {
            begin.call(this);
            this._tessRound = 0;
            // Only to unlock a running session. Signing in needs the PIN, which opens the keyring.
            // The first digit may have woken the screen, and is then already there.
            this._tessLooking = this._reauthOnly && !!this._userName && this.tessTyped?.() === false;
            if (this._tessLooking)
                this._startService(SERVICE).catch(logError);
            this.tessStop = () => {
                if (!this._tessLooking)
                    return;
                this._tessLooking = false;
                this._tessRound = ROUNDS;
                if (this._tessPause)
                    GLib.source_remove(this._tessPause);
                this._tessPause = 0;
                this.tessRow?.hide();
                ask('face_cancel').catch(logError);
            };
        });

        override('_onInfo', handle => function (client, service, text) {
            if (service !== SERVICE)
                handle.call(this, client, service, text);
            else if (this._tessLooking)
                this.tessRow?.say(text);
        });

        // GDM's own "Sorry, that didn't work" says less than what tess just said.
        override('_onProblem', handle => function (client, service, text) {
            if (service !== SERVICE)
                handle.call(this, client, service, text);
        });

        // tessd cannot use face now, for example because the PIN is due. Say why and leave it at that.
        override('_onServiceUnavailable', handle => function (client, service, text) {
            if (service === SERVICE)
                this._tessRound = ROUNDS;
            handle.call(this, client, service, text);
        });

        override('_onConversationStopped', handle => function (client, service) {
            if (service !== SERVICE) {
                handle.call(this, client, service);
                return;
            }
            this._activeServices.delete(service);
            this.tessRow?.rest();
            if (!this._tessLooking)
                return;
            if (++this._tessRound >= ROUNDS) {
                this._tessLooking = false;
                const text = this.tessRow?.text;
                // What tessd says when face is off for now already tells what to do instead.
                if (text && !/PIN|password/.test(text))
                    this.tessRow.say(`${text === LOOKING ? 'Face unlock stopped' : text}. Use your PIN or password.`);
                this.tessRow?.rest();
                return;
            }
            this._tessPause = GLib.timeout_add(GLib.PRIORITY_DEFAULT, PAUSE_MS, () => {
                this._tessPause = 0;
                if (this._userVerifier && this._tessLooking) {
                    this._hold = new Batch.Hold();
                    this._startService(SERVICE).catch(logError);
                }
                return GLib.SOURCE_REMOVE;
            });
        });

        override('clear', clear => function () {
            if (this._tessPause) {
                GLib.source_remove(this._tessPause);
                this._tessPause = 0;
            }
            clear.call(this);
        });
    }

    // Someone who wakes the screen wants in, so open the prompt right away if face may do the rest.
    _patchShield() {
        const shield = Object.getPrototypeOf(Main.screenShield);
        let byNotification = false;

        this._injections.overrideMethod(shield, '_wakeUpScreen', wake => function () {
            byNotification = true;
            try {
                wake.call(this);
            } finally {
                byNotification = false;
            }
        });

        this._injections.overrideMethod(shield, '_onUserBecameActive', activate => function () {
            activate.call(this);
            if (!this._isLocked || byNotification)
                return;
            ask('status').then(status => {
                if (status?.face_ready && this._isLocked)
                    this._dialog?.activate();
            }).catch(logError);
        });
    }
}
