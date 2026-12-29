// The Tess lock screen: choose between face, PIN and password.
//
// GNOME already runs a fingerprint reader next to the password. This does the same with the PAM service
// gdm-tess-face. Looking at the camera unlocks; typing stops the camera. All decisions are made by tessd; this
// only starts the service and shows what it says. What it looks like is in ways.js.
//
// "unlock-dialog" is needed in session-modes because the lock screen is where all of this happens.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import * as AuthPrompt from 'resource:///org/gnome/shell/gdm/authPrompt.js';
import * as Batch from 'resource:///org/gnome/shell/gdm/batch.js';
import * as GdmUtil from 'resource:///org/gnome/shell/gdm/util.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {Extension, InjectionManager} from 'resource:///org/gnome/shell/extensions/extension.js';

import {FaceControl, SERVICE, Ways, ask, recall, remember, startsWithFace} from './ways.js';

// How often to look each time the prompt opens, so that the camera does not stay on for nobody.
const ROUNDS = 3;
const PAUSE_MS = 1800;

// All that GDM says about a wrong PIN or password, in the user's language. The prompt says which it was.
const REFUSED = [
    'Sorry, password authentication didn’t work. Please try again.',
    'Sorry, that didn’t work. Please try again.',
];

function closeControl(verifier) {
    verifier._tessControl?.close();
    verifier._tessControl = null;
}

async function startFace(verifier) {
    if (verifier._tessResuming || verifier._tessControl)
        return;
    const client = verifier._userVerifier;
    const control = verifier._tessControl = new FaceControl();
    const answer = await ask('face_control', control);
    if (verifier._tessControl !== control)
        return;
    if (answer?.result !== 'ok' || verifier._userVerifier !== client) {
        closeControl(verifier);
        verifier._tessLooking = false;
        verifier.tessWays?.faceDone(null);
        return;
    }
    if (!verifier._hold?.isAcquired())
        verifier._hold = new Batch.Hold();
    await verifier._startService(SERVICE);
    // GDM could not start it.
    if (verifier._tessControl === control && !verifier._activeServices.has(SERVICE)) {
        closeControl(verifier);
        verifier._tessLooking = false;
        verifier.tessWays?.faceDone(null);
    }
}

export default class TessFaceExtension extends Extension {
    enable() {
        const icon = Gio.icon_new_for_string(`${this.path}/face-symbolic.svg`);
        this._injections = new InjectionManager();
        this._live = new Set();
        this._session = {active: true};
        recall();
        this._patchPrompt(icon);
        this._patchVerifier();
        this._patchShield();
    }

    disable() {
        this._session.active = false;
        this._injections.clear();
        this._injections = null;
        for (const ways of [...this._live]) {
            const verifier = ways._verifier;
            verifier.tessStop?.();
            if (verifier._activeServices?.has(SERVICE))
                verifier._unavailableServices.add(SERVICE);
            verifier.tessLook = verifier.tessStop = null;
            const prompt = ways._prompt;
            const dialog = Main.screenShield._dialog;
            if (dialog?._authPrompt === prompt && !prompt._tessFocusHandoff) {
                // GNOME 48 can grab the dialog instead of its open password field on a second lock.
                // Keep the field usable for this conversation only. Destroying the prompt disconnects it.
                prompt._tessFocusHandoff = true;
                dialog.connectObject('key-focus-in', () => {
                    if (dialog._activePage === dialog._promptBox && prompt._entry?.reactive)
                        prompt._entry.grab_key_focus();
                }, prompt);
            }
            ways.destroy();
        }
        this._live = null;
    }

    _patchPrompt(icon) {
        const live = this._live;
        // Whatever goes wrong in here, GNOME's own prompt has to go on working.
        const safely = (prompt, action) => {
            try {
                if (prompt.tessWays)
                    action(prompt.tessWays);
            } catch (e) {
                logError(e);
            }
        };
        const override = (name, make) =>
            this._injections.overrideMethod(AuthPrompt.AuthPrompt.prototype, name, make);

        override('begin', begin => function (...args) {
            try {
                if (!this.tessWays && this._mode === AuthPrompt.AuthPromptMode.UNLOCK_ONLY) {
                    const ways = new Ways(this, icon);
                    this.tessWays = ways;
                    live.add(ways);
                    this.connect('destroy', () => {
                        closeControl(ways._verifier);
                        live.delete(ways);
                        this.tessWays = null;
                    });
                }
            } catch (e) {
                logError(e);
            }
            safely(this, ways => ways.begin());
            begin.apply(this, args);
        });

        override('_onAskQuestion', question_ => function (verifier, service, question, secret) {
            const ours = secret && service === GdmUtil.PASSWORD_SERVICE_NAME;
            const foreign = !ours || !/^(PIN or password|Password): ?$/.test(question);
            // Unless GNOME kept an answer that was typed before, and sends it now.
            const pin = !foreign && question.startsWith('PIN') && !this._preemptiveAnswer;
            safely(this, ways => ways.asks(foreign, false));
            question_.call(this, verifier, service, question, secret);
            safely(this, ways => ways.asks(foreign, pin));
        });

        override('_activateNext', activate => function (...args) {
            safely(this, ways => ways.sent());
            activate.apply(this, args);
        });

        override('_onVerificationFailed', fail => function (verifier, service, ...args) {
            fail.call(this, verifier, service, ...args);
            if (service === GdmUtil.PASSWORD_SERVICE_NAME)
                safely(this, ways => ways.failed());
        });
    }

    _patchVerifier() {
        const verifier = GdmUtil.ShellUserVerifier.prototype;
        const session = this._session;
        // tessd hears of typing and of a new try in the order in which they happened, also from one prompt to the next.
        const shield = Main.screenShield;
        shield._tessMessages ??= Promise.resolve();
        const tell = action => (shield._tessMessages = shield._tessMessages.then(action).catch(logError));

        const override = (name, make) => this._injections.overrideMethod(verifier, name, make);

        override('_beginVerification', begin => function () {
            closeControl(this);
            begin.call(this);
            if (!session.active)
                return;
            this._tessRound = 0;
            // Only to unlock a running session. Signing in needs the PIN or password.
            // The first digit may have woken the screen, and is then already there.
            this._tessLooking = this._reauthOnly && !!this._userName && this.tessWays?.touched === false &&
                !this._tessWait;
            if (this._tessLooking)
                startFace(this).catch(logError);
            this.tessWays?.looking(this._tessLooking);

            this.tessStop = () => {
                this._tessLook = null;
                closeControl(this);
                this._tessResuming = false;
                if (!this._tessLooking)
                    return;
                this._tessLooking = false;
                if (this._tessPause)
                    GLib.source_remove(this._tessPause);
                this._tessPause = 0;
                this.tessWays?.looking(false);
                tell(async () => {
                    const answer = await ask('face_cancel');
                    if (answer?.result !== 'ok')
                        await ask('face_cancel');
                });
            };

            // Asked for by the user, also after typing.
            this.tessLook = () => {
                if (this._tessLooking || !this._userVerifier)
                    return;
                this._tessLooking = true;
                this._tessResuming = true;
                this._tessRound = 0;
                this.tessWays?.looking(true);
                const look = this._tessLook = {};
                tell(() => this._tessLook === look && this._userVerifier ? ask('face_resume') : null).then(answer => {
                    if (!session.active || this._tessLook !== look)
                        return;
                    this._tessResuming = false;
                    if (answer?.result !== 'ok') {
                        this.tessStop?.();
                        return;
                    }
                    // Otherwise the attempt that was just stopped starts the next one when it ends.
                    if (this._userVerifier && this._tessLooking && !this._tessPause && !this._activeServices.has(SERVICE)) {
                        startFace(this).catch(logError);
                    }
                }).catch(logError);
            };
        });

        override('_onVerificationComplete', complete => function (client, service) {
            if (service === SERVICE && this._userVerifier !== client)
                return;
            closeControl(this);
            try {
                this.tessWays?.succeeded(service);
            } catch (e) {
                logError(e);
            }
            complete.call(this, client, service);
        });

        override('_onInfo', handle => function (client, service, text) {
            if (service !== SERVICE) {
                handle.call(this, client, service, text);
            } else if (this._userVerifier === client && this._tessLooking) {
                this._tessText = text;
                this.tessWays?.faceSays(text);
            }
        });

        // GDM's own "Sorry, that didn't work" says less than what the prompt says.
        override('_onProblem', handle => function (client, service, text) {
            const known = service === GdmUtil.PASSWORD_SERVICE_NAME && this.tessWays?.explains &&
                REFUSED.some(refused => text === refused || text === GLib.dgettext('gdm', refused));
            if (service !== SERVICE && !known)
                handle.call(this, client, service, text);
        });

        // tessd cannot use face now, for example because the PIN is due. Say why and leave it at that.
        override('_onServiceUnavailable', handle => function (client, service, text) {
            if (service === SERVICE) {
                if (this._userVerifier !== client)
                    return;
                closeControl(this);
                const why = this._tessLooking ? this._tessText : null;
                this._tessLooking = false;
                this.tessWays?.faceOff(why);
            }
            handle.call(this, client, service, text);
        });

        override('_onConversationStopped', handle => function (client, service) {
            if (service !== SERVICE) {
                handle.call(this, client, service);
                return;
            }
            if (this._userVerifier !== client)
                return;
            this._activeServices.delete(service);
            closeControl(this);
            if (!this._tessLooking)
                return;
            if (++this._tessRound >= ROUNDS) {
                this._tessLooking = false;
                this.tessWays?.faceDone(this._tessText);
                return;
            }
            this._tessPause = GLib.timeout_add(GLib.PRIORITY_DEFAULT, PAUSE_MS, () => {
                this._tessPause = 0;
                if (this._userVerifier && this._tessLooking) {
                    startFace(this).catch(logError);
                }
                return GLib.SOURCE_REMOVE;
            });
        });

        override('clear', clear => function () {
            if (this._tessPause) {
                GLib.source_remove(this._tessPause);
                this._tessPause = 0;
            }
            this._tessLooking = false;
            closeControl(this);
            this._tessResuming = false;
            this._tessLook = null;
            clear.call(this);
        });
    }

    // Whoever wakes a screen that locked itself wants in, so open the prompt right away if face did the rest the last time
    // and may do it again. Whoever locked it on purpose, or closed the lid, may be leaving. Then face waits for a key, a click
    // or a swipe.
    _patchShield() {
        const shield = Object.getPrototypeOf(Main.screenShield);
        const session = this._session;
        const override = (name, make) => this._injections.overrideMethod(shield, name, make);

        override('_wakeUpScreen', wake => function () {
            this._tessNotification = true;
            try {
                wake.call(this);
            } finally {
                this._tessNotification = false;
            }
        });

        override('_onStatusChanged', change => function (...args) {
            change.apply(this, args);
            if (this._lockTimeoutId)
                this._tessIdle = this._activationTime;
        });

        // Whatever goes wrong in here, the screen has to get locked.
        const safely = action => {
            try {
                action();
            } catch (e) {
                logError(e);
            }
        };

        // GNOME's timer clears its ID before it locks.
        override('lock', lock => function (...args) {
            const byTimer = this._tessIdle && this._tessIdle === this._activationTime && !this._lockTimeoutId;
            this._tessByItself = byTimer && !this._isLocked;
            const verifier = this._dialog?._authPrompt?._userVerifier;
            if (byTimer) {
                this._tessIdle = 0;
            } else if (verifier) {
                verifier._tessWait = true;
                safely(() => {
                    verifier.tessStop?.();
                    verifier.tessWays?.faceDone('Press Enter to look again');
                });
            }
            lock.apply(this, args);
        });

        // This takes the keyboard away from a prompt that is already open.
        override('activate', activate => function (...args) {
            activate.apply(this, args);
            safely(() => this._dialog?._authPrompt?._entry?.grab_key_focus());
        });

        override('_onUserBecameActive', activate => function () {
            activate.call(this);
            if (!session.active || !this._isLocked || !this._tessByItself || this._tessNotification || !startsWithFace())
                return;
            ask('status').then(status => {
                if (!session.active)
                    return;
                // An open prompt has asked itself.
                if (!this._dialog?._authPrompt?.tessWays)
                    remember(status);
                if (status?.face_ready && this._isLocked && this._tessByItself)
                    this._dialog?.activate();
            }).catch(logError);
        });
    }
}
