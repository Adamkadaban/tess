// One locked computer: GNOME's screen shield, dialog, prompt and verifier with the extension, someone at the keyboard,
// GDM with its two services, and tessd. `enabled` says what can happen next, `apply` lets it happen, and `check` looks
// for anything that must never be. The names P7, P12 and so on are those in verify/PROPERTIES.md. P15 and P18 are in README.md.

import {Clutter, GLib, Gio, St, UserVerifier, stage, useSignalTracker, world} from './gi.js';
import {modules, session, sessionMode} from './shell.js';
import {EXTENSION, extensionModule, gnomeModule} from './loader.js';

useSignalTracker(await gnomeModule('misc/signalTracker.js'));
const AuthPrompt = await gnomeModule('gdm/authPrompt.js');
export const {AuthPromptStatus} = AuthPrompt;
const {ShellUserVerifier} = await gnomeModule('gdm/util.js');
const {UnlockDialog} = await gnomeModule('ui/unlockDialog.js');
const {ScreenShield} = await gnomeModule('ui/screenShield.js');
await gnomeModule('ui/main.js');
const {default: TessFace} = await extensionModule('extension.js');
const {Ways, remember, startsWithFace, SERVICE} = await extensionModule('ways.js');

export {SERVICE};
const PASSWORD = 'gdm-password';
const PIN_QUESTION = 'PIN or password: ';
const QUESTIONS = {
    own: [PIN_QUESTION, true],
    password: ['Password: ', true],
    code: ['Verification code: ', true],
    name: ['Login name: ', false],
};
export const LAST = '/state/tess/last-unlock.json';
export const GRACE = 200;
const PAUSE = 1800;

const status = change => ({
    result: 'status', enrolled: true, boot_state_ok: true, pin_available: true, pin_length: 2, face_enrolled: true,
    face_ready: true, face_note: null, ...change,
});
export const STATUS = {
    ready: status(),
    noPin: status({pin_available: false}),
    noFace: status({face_ready: false, face_note: 'too many face attempts; use your PIN'}),
    longer: status({pin_length: 3}),
    unknown: status({pin_length: 0}),
    none: null,
};

const KEYS = {
    '1': [0x31, '1'],
    a: [0x61, 'a'],
    space: [Clutter.KEY_space, ' '],
    back: [Clutter.KEY_BackSpace, ''],
    enter: [Clutter.KEY_Return, ''],
    left: [Clutter.KEY_Left, ''],
    right: [Clutter.KEY_Right, ''],
    esc: [Clutter.KEY_Escape, ''],
};

const USER = new Set([...Object.keys(KEYS), 'paste', 'tab', 'field', 'face', 'pin', 'password', 'tap']);

let room = null;

// What happened, for `check`. GNOME's functions are wrapped below the extension, its own around it.
const around = (prototype, name, make) => (prototype[name] = make(prototype[name]));
around(AuthPrompt.AuthPrompt.prototype, '_activateNext', next => function (...args) {
    room.sends(this);
    return next.apply(this, args);
});
around(ShellUserVerifier.prototype, 'answerQuery', answer => function (service, text) {
    room.answers.push({service, text, alone: room.sentAlone, pin: room.sentPin});
    return answer.call(this, service, text);
});
around(Ways.prototype, 'choose', choose => function (way) {
    room.choices++;
    return choose.call(this, way);
});
around(Ways.prototype, '_lookAgain', look => function () {
    Object.assign(room.typing, {typed: false, reported: false});
    return look.call(this);
});
const from = name => around(Ways.prototype, name, f => function (...args) {
    const before = world.origin;
    world.origin = {name, tried: this._tried, ways: this};
    try {
        return f.apply(this, args);
    } finally {
        world.origin = before;
    }
});
from('begin');
from('failed');
// What ways.js counts, which is what GNOME sends off. `wrong` below is what reached PAM.
around(Ways.prototype, 'sent', sent => function () {
    if (this._active && this._way === 'pin')
        room.countedPins++;
    return sent.call(this);
});
around(Ways.prototype, 'succeeded', succeeded => function (service) {
    if (room)
        room.countedPins = 0;
    return succeeded.call(this, service);
});

// The steps of one prompt, for verify/lockscreen.py: what a function of ways.js, or GNOME's question, found and left.
// Only the outermost call counts. A step `env` is what changed since the last one.
const steps = {seen: null, inside: false, last: null};
export const record = seen => (steps.seen = seen);

// How long ways.js thinks the PIN is, and whether it would send one. It does not say, so this tries. Only an answer of
// tessd changes the length.
const pinLength = () => {
    if (room.pinLength === undefined || room.answering)
        room.pinLength = tryLengths();
    return room.pinLength;
};
const tryLengths = () => {
    const {inside} = steps;
    steps.inside = true;
    const entry = {text: ''};
    let longer = false;
    room.wouldSend = false;
    const probe = Object.create(Ways.prototype, {_active: {value: true}});
    Object.assign(probe, {
        _prompt: {_entry: entry}, _verifier: {}, _way: 'pin', _timer: 0, say() {},
        _submitSoon: () => (room.wouldSend = true),
        choose: () => (longer = true),
    });
    try {
        for (entry.text = '1'; ; entry.text += '1') {
            probe._onText(entry);
            if (longer)
                return entry.text.length - 1;
        }
    } catch {
        return null;
    } finally {
        steps.inside = inside;
    }
};

const view = ways => {
    const {_prompt: prompt} = ways;
    const timer = world.timers.find(t => t.id === ways._timer);
    return {
        text: prompt._entry.text, way: ways._way ?? 'none', timer: !!timer, snap: timer?.since.text ?? '',
        foreign: ways.foreign, pinAsked: !!ways._pinAsked, shown: !!ways._shown, length: pinLength(),
        reactive: prompt._entry.reactive, querying: !!prompt._queryingService, open: !!prompt.tessOpen,
        own: !!prompt.tessOwn, wrong: Math.min(room.countedPins, 3),
    };
};

function step(name, ways, args, call) {
    const {_prompt: prompt} = ways;
    if (!steps.seen || steps.inside || !prompt?._entry || prompt._destroying)
        return call();
    const before = view(ways);
    // GLib has already forgotten the timer when it calls.
    if (name === 'fire')
        Object.assign(before, {timer: true, snap: args.snap});
    if (steps.last?.ways === ways) {
        // ways.js takes in the answer of tessd and calls _apply() at once, so that is one step.
        if (name === '_apply')
            before.length = steps.last.after.length;
        // The field tells of a change after it.
        if (name === 'text')
            before.text = steps.last.after.text;
        steps.seen.add(JSON.stringify(['env', {}, steps.last.after, before]));
    }
    const {submitted} = room;
    steps.inside = true;
    try {
        return call();
    } finally {
        steps.inside = false;
        steps.last = null;
        if (['sent', 'fire', 'failed', 'succeeded', 'begin'].includes(name) && tryLengths() &&
            room.wouldSend !== room.countedPins < 3)
            room.violated('P18', `ways.js does not count ${room.countedPins} wrong PINs`);
        if (prompt._entry) {
            const after = view(ways);
            steps.seen.add(JSON.stringify([name, {...args, sent: room.submitted > submitted}, before, after]));
            steps.last = {ways, after};
        }
    }
}
for (const name of ['begin', '_apply', 'choose', 'asks', 'sent', 'failed', 'succeeded', 'faceOff', 'faceDone', 'destroy', '_onKey'])
    around(Ways.prototype, name, f => function (...args) {
        return step(name, this, {}, () => f.apply(this, args));
    });
around(Ways.prototype, '_onText', f => function (entry) {
    return step(entry === this._prompt._entry ? 'text' : 'other', this, {}, () => f.call(this, entry));
});

// GNOME 48 answers or tries again after something else unlocked the screen while it still showed a message.
const GNOMES_OWN = /reading '(connectObject'\)\s+at ShellUserVerifier._connectSignals .*\s+at ShellUserVerifier._retry |call_answer_query'\)\s+at ShellUserVerifier.answerQuery )/;

const drain = () => new Promise(setImmediate);

export class Room {
    // known: what tessd said before. face: whether that unlocked last. usual: what was typed last. locked: how it got locked, or null.
    // answers: what tessd may say. faceStarts: whether GDM can start the face service. asks: PAM's questions.
    constructor(config) {
        this.config = {
            known: 'ready', face: true, usual: 'pin', locked: 'idle', answers: ['ready', 'noPin', 'none'], faceStarts: true,
            asks: ['own', 'code'], session: false, info: false, lost: false, rebase: false, ...config,
        };
    }

    async open() {
        room = this;
        Object.assign(world, {
            now: 1, timers: [], requests: [], connecting: [], focus: null, problems: [], spoken: [], textChanges: 0, watch: null,
            origin: '', gdm: this, timerAdded: timer => this._timerAdded(timer),
            expected: e => !this.config.faceStarts && e.message === 'helper',
        });
        this.opening = null;
        this.verifier = null;
        this.answers = [];
        this.choices = 0;
        this.sentAlone = false;
        this.firing = null;
        this.submitted = 0;
        this.disabled = false;
        this.control = this.jobControl = null;
        this.typing = {typed: false, reported: false, tessd: false, lost: 0};
        this.length = null;
        steps.last = null;
        this.pinLength = undefined;
        this.trail = '';
        this.countedPins = 0;
        this.wrong = 0;
        this.sentPin = false;
        this.answering = false;
        this.purpose = false;
        this.asked = true;
        this.notes = [];
        this.last = '';

        const Main = modules['ui/main.js'];
        Main.layoutManager.screenShieldGroup = new St.Widget({visible: false});
        Main.uiGroup.add_child(Main.layoutManager.screenShieldGroup);
        Object.assign(sessionMode, {currentMode: 'user', unlockDialog: UnlockDialog, changed: null});
        this.shield = new ScreenShield();
        Main.useShield(this.shield);
        Ways.prototype.succeeded.call({}); // Forgets the wrong PINs of the room before.
        world.files.set(LAST, JSON.stringify({face: this.config.face, typed: this.config.usual}));
        remember(STATUS[this.config.known]);
        this.length = STATUS[this.config.known]?.pin_length ?? null;
        this.extension = new TessFace({path: EXTENSION});
        this._enable();
        await drain();
        if (this.config.locked === 'idle') {
            await this.apply('idle');
            while (world.timers.length)
                await this._gnomeTimer();
        } else if (this.config.locked) {
            await this.apply(this.config.locked);
            while (world.timers.length)
                await this._gnomeTimer();
        }
        this.last = '';
        return this;
    }

    async close() {
        sessionMode.changed = null;
        if (!this.disabled)
            this.extension.disable();
        this.shield._dialog?.destroy();
        for (const child of modules['ui/main.js'].uiGroup.get_children())
            child.destroy();
        stage.run_dispose(); // The shield of this room still waits there for the mouse.
        global.shutdown?.();
        await drain();
        room = null;
    }

    async _gnomeTimer() {
        const [timer] = world.timers.filter(t => t.kind === 'gnome').sort((a, b) => a.due - b.due);
        await this._fire(timer);
    }

    async _fire(timer) {
        world.timers.splice(world.timers.indexOf(timer), 1);
        world.now = Math.max(world.now, timer.due);
        this.firing = timer;
        try {
            timer.callback();
        } catch (e) {
            world.problem('exception', e);
        }
        this.firing = null;
        await this._settle();
    }

    async _settle() {
        await drain();
        const connectsNow = c => !this.config.delayConnect || !c.cancellable;
        while (world.connecting.some(connectsNow)) {
            for (const c of world.connecting.filter(connectsNow)) {
                const {callback, origin} = c;
                world.connecting.splice(world.connecting.indexOf(c), 1);
                callback({origin});
            }
            if (!this.config.delayControl && world.requests.some(r => r.op === 'face_control'))
                this._tessd('face_control', 0, 'ok');
            await drain();
        }
        world.now++;
        if (this.answering)
            this.pinLength = undefined;
        this.answering = false;
        this.check();
    }

    get dialog() {
        return this.shield._dialog;
    }

    get prompt() {
        return this.dialog?._authPrompt ?? null;
    }

    get ways() {
        return this.prompt?.tessWays ?? null;
    }

    get face() {
        return this.verifier?.services[SERVICE] ?? null;
    }

    get password() {
        return this.verifier?.services[PASSWORD] ?? null;
    }

    get liveControl() {
        return !!this.control && !this.control.closed;
    }

    get faceCanWin() {
        return this.face?.looking && !this.face.cancelled && this.liveControl && this.jobControl === this.control;
    }

    // GDM

    opens(answer) {
        this.opening = answer;
        this.typing.typed = false;
    }

    start(verifier, service, answer) {
        if (service === SERVICE) {
            if (this.purpose && !this.asked)
                this.violated('P15', 'face started, but nobody asked for the prompt since the lock or the sleep');
            if (!this.config.faceStarts) {
                answer.reject(new GLib.Error(Gio.DBusError, Gio.DBusError.SPAWN_FAILED, 'helper'));
                return;
            }
        }
        if (verifier.services[service]) {
            this.violated('twice', `${service} started while it runs`);
            answer.reject(new GLib.Error(Gio.DBusError, Gio.DBusError.SPAWN_FAILED, 'helper'));
            return;
        }
        verifier.services[service] = {question: null, answered: false, looking: false, cancelled: false};
        answer.resolve();
    }

    answered(verifier, service, text) {
        const answer = this.answers.shift();
        const conversation = verifier.services[service];
        if (answer?.text !== text)
            this.violated('twice', `${text} was sent, but ${answer?.text} was next`);
        // It was refused before GNOME had shown all messages.
        if (!conversation?.question)
            return;
        if (answer.alone && conversation.question !== PIN_QUESTION)
            this.violated('P12', `${text} was sent by itself and answers "${conversation.question}"`);
        conversation.question = null;
        conversation.answered = true;
        // Wrong until the screen is unlocked, whether or not anyone hears that it was.
        if (answer.pin)
            this.wrong++;
    }

    cancelled(verifier) {
        if (verifier.services[PASSWORD] && (['disable', 'rebase'].includes(this.last) || this.last.startsWith('face_cancel:')))
            this.violated('P22', 'stopping face discarded the password conversation');
        verifier.services = {};
        this.trail += 'c';
        this.answers = [];
        if (this.verifier === verifier)
            this.verifier = null;
    }

    _ends(service, ...before) {
        const {verifier} = this;
        delete verifier.services[service];
        for (const [signal, ...args] of before)
            verifier.emit(signal, service, ...args);
        verifier.emit('conversation-stopped', service);
    }

    async _accept(service) {
        const {verifier} = this;
        if (service === SERVICE && (!this.faceCanWin || this.typing.typed || this.disabled))
            this.violated('P7', 'GDM accepted face without a current look');
        delete verifier.services[service];
        verifier.emit('verification-complete', service);
        await this._settle();
        // GDM has already decided. The extension cannot take its success back.
        await this._unlock();
    }

    async _unlock() {
        this.wrong = 0;
        session.login.emit('Unlock');
        await this._settle();
        while (this.dialog && world.timers.some(t => t.kind === 'gnome'))
            await this._gnomeTimer();
        this.purpose = false;
        this.asked = true;
    }

    _enable() {
        this.extension.enable();
        // What waits for tessd is in closures. This is how they came about.
        around(ShellUserVerifier.prototype, '_beginVerification', begin => function () {
            begin.call(this);
            room.trail += 'b';
            around(this, 'tessStop', stop => () => {
                room.trail += this._userVerifier ? 's' : 'S';
                stop();
            });
            around(this, 'tessLook', look => () => {
                room.trail += this._userVerifier ? 'l' : 'L';
                look();
            });
        });
        around(AuthPrompt.AuthPrompt.prototype, '_onAskQuestion', ask => function (verifier, service, question, secret) {
            const call = () => {
                const early = !!this._preemptiveAnswer;
                this.tessOwn = question === PIN_QUESTION;
                this.tessOpen = true;
                ask.call(this, verifier, service, question, secret);
                if (early)
                    this.tessOpen = false;
            };
            const own = question === PIN_QUESTION;
            return this.tessWays ? step('ask', this.tessWays, {own, early: !!this._preemptiveAnswer}, call) : call();
        });
    }

    // Monitors

    violated(property, why) {
        this.notes.push(`${property}: ${why}`);
    }

    _timerAdded(timer) {
        if (timer.kind === 'gnome')
            return;
        const {prompt} = this;
        timer.since = {
            entry: prompt?._entry, text: prompt?._entry?.text, textChanges: world.textChanges, choices: this.choices,
        };
        if (timer.kind === 'ways' && prompt?.tessWays) {
            const {callback} = timer;
            const ways = prompt.tessWays;
            timer.callback = () => step('fire', ways, {snap: timer.since.text}, callback);
        }
    }

    // GNOME takes what is in the field.
    sends(prompt) {
        this.submitted++;
        prompt.tessOpen = false;
        this.sentPin = !!prompt.tessWays?._active && prompt.tessWays._way === 'pin';
        this.sentAlone = this.firing?.kind === 'ways';
        if (!this.sentAlone)
            return;
        const {text} = prompt._entry;
        const {since, delay} = this.firing;
        const problem =
            !/^[0-9]+$/.test(text) && 'it is not all digits' ||
            text.length !== this.length && `the PIN has ${this.length} digits` ||
            delay < GRACE && `it waited only ${delay} ms` ||
            (since.textChanges !== world.textChanges || since.text !== text) && 'it changed meanwhile' ||
            since.choices !== this.choices && 'something else was chosen meanwhile' ||
            prompt.tessWays?._way !== 'pin' && 'PIN is not selected' ||
            !prompt._queryingService && 'nobody asked yet' ||
            (!this.password?.question || this.answers.length) && 'the question has its answer';
        if (problem)
            this.violated('P12', `${text} was sent by itself, but ${problem}`);
        if (this.wrong >= 3)
            this.violated('P18', `${text} was sent by itself after ${this.wrong} wrong PINs`);
    }

    get _ring() {
        const ring = this.ways?._ring;
        return ring && !ring._destroyed ? ring.opacity > 0 : null;
    }

    check() {
        const {prompt, ways, face, typing} = this;
        const tess = world.timers.filter(t => t.kind !== 'gnome');
        for (const {kind, detail} of world.problems.splice(0)) {
            if (!GNOMES_OWN.test(detail))
                this.violated(kind, detail);
        }
        if ((!prompt || this.disabled) && tess.length)
            this.violated('timer', `one of ${tess[0].delay} ms is left after the prompt`);
        const inFlight = world.requests.some(r => r.op !== 'status') ||
            world.connecting.some(c => c.cancellable && !c.cancellable.is_cancelled());
        const pending = inFlight || tess.some(t => t.kind === 'extension');
        const waits = inFlight || tess.some(t => t.kind === 'extension' && t.delay !== PAUSE);
        if (!waits)
            this.trail = '';

        if (typing.typed && this.liveControl)
            this.violated('P7', `someone ${typing.typed}, and tessd does not know`);
        if (this.disabled && this.liveControl)
            this.violated('P7', 'the extension is disabled and tessd still has permission');

        if (!prompt || prompt.verificationStatus === AuthPrompt.AuthPromptStatus.VERIFICATION_SUCCEEDED)
            return;
        const verifier = prompt._userVerifier;
        const ring = this._ring;
        if (ring !== null && verifier._userVerifier && this.verifier) {
            if (ring !== !!verifier._tessLooking)
                this.violated('ring', `it is ${ring ? 'on' : 'off'}, and the extension is ${ring ? 'not ' : ''}looking`);
            if (ring && !face && !pending)
                this.violated('ring', 'it is on, but the camera is off and stays off');
            if (!ring && this.faceCanWin && !pending)
                this.violated('ring', 'it is off, but the camera is on');
        }

        if (ways?._active && ways._way === 'pin' && ways.typed && prompt._entry.reactive && this.countedPins >= 3 &&
            !/press Enter/i.test(ways._note.text))
            this.violated('note', `it says "${ways._note.text}", but only Enter sends the PIN`);

        const entry = prompt._entry;
        if (this.password?.question && !this.answers.length && !world.timers.some(t => t.kind === 'gnome')) {
            const problem =
                !(entry.reactive && entry.clutter_text.reactive) && 'does not react' ||
                !entry.mapped && 'is hidden' ||
                !(world.focus && prompt.contains(world.focus)) && 'has lost the keyboard' ||
                entry.text !== '' && entry.opacity !== 255 && 'does not show what is typed' ||
                entry.opacity !== 255 && ways?._way !== 'face' && 'cannot be seen';
            if (problem)
                this.violated('P13', `PAM asks, and the field ${problem}`);
        }
    }

    // Events

    enabled() {
        const {config, dialog, prompt, ways, password, face, typing} = this;
        const events = [];
        if (world.connecting.length)
            events.push('connect');
        const requests = {};
        for (const {op, admitted} of world.requests) {
            const at = requests[op] = (requests[op] ?? -1) + 1;
            const answers = op === 'status' ? config.answers : ['ok', ...config.lost ? ['lost'] : []];
            if (at < 3)
                events.push(...answers.map(answer => `${op}:${at}:${answer}`));
            if (op === 'face_control' && config.delayControl && !admitted)
                events.push(`${op}:${at}:admit`);
        }
        for (const delay of new Set(world.timers.map(t => `${t.kind}:${t.delay}`)))
            events.push(delay);
        if (config.session) {
            events.push('idle', 'lock', 'lock-keys', 'sleep', 'wake');
            if (dialog)
                events.push('notification');
        }
        if (config.rebase && !this.disabled)
            events.push('rebase', 'disable');
        if (world.watch)
            events.push('active');
        if (!dialog)
            return events;

        events.push('unlock');
        if (dialog._activePage === dialog._clock && !dialog._promptBox.visible) {
            events.push('space', '1', 'tap');
        } else if (prompt) {
            const entry = prompt._entry;
            const inField = world.focus === entry.clutter_text;
            if (world.focus) {
                if (entry.text.length < 4)
                    events.push('1', 'a', 'space', 'paste');
                if (entry.text !== '')
                    events.push('back');
                else
                    events.push('left', 'right');
                events.push('enter', 'esc', 'tab');
            }
            if (!inField && entry.reactive && entry.mapped)
                events.push('field');
            for (const [way, button] of Object.entries(ways?._buttons ?? {})) {
                if (button.mapped && button.reactive)
                    events.push(way);
            }
            if (dialog._activePage === dialog._clock)
                events.push('tap');
        }

        if (this.opening && !this.opening.cancellable.is_cancelled())
            events.push('open');
        if (password) {
            // Not while GNOME still keeps the last answer back.
            if (!this.answers.length)
                events.push(...config.asks.map(name => `ask:${name}`));
            events.push('refuse');
            if (config.info)
                events.push('info');
            if (password.answered)
                events.push('accept');
        }
        if (face) {
            if (!face.looking && !typing.tessd && this.liveControl)
                events.push('face:looks', 'face:off');
            if (face.looking || typing.tessd || !this.liveControl)
                events.push('face:ends');
            if (this.faceCanWin)
                events.push('face:wins');
        }
        if (typing.tessd && (!face || face.looking))
            events.push('4-seconds');
        return events;
    }

    async apply(event) {
        this.last = event;
        const [what, ...rest] = event.split(':');
        const before = {
            text: this.prompt?._entry.text, submitted: this.submitted,
            focus: world.focus, active: this.ways?._active,
            field: this.prompt && world.focus === this.prompt._entry.clutter_text && this.prompt._entry.reactive,
        };
        if (USER.has(event))
            this.asked = true;
        if (KEYS[what])
            this._press(...KEYS[what]);
        else if (['cancel', 'status'].includes(what) || what.startsWith('face_'))
            this._tessd(what, Number(rest[0]), rest[1]);
        else if (['ways', 'extension', 'gnome'].includes(what))
            return this._fire(world.timers.find(t => t.kind === what && t.delay === Number(rest[0])));
        else if (what === 'unlock')
            return this._unlock();
        else if (event === 'face:wins')
            return this._accept(SERVICE);
        else if (what === 'accept')
            return this._accept(PASSWORD);
        else
            this[`_${event.replace(/[-:].*/, '')}`](...rest, event);

        // Mutter notices every key and click, too.
        if (USER.has(event) && world.watch)
            this._active();

        const entry = this.prompt?._entry;
        if (['1', 'a', 'space', 'paste'].includes(what) && entry?.text && entry.text !== before.text)
            Object.assign(this.typing, {typed: 'types', reported: false});
        if (this._chose(what, before) && this.ways._way !== 'face')
            Object.assign(this.typing, {typed: 'chose to type', reported: false});
        if (before.field && (what === '1' || what === 'a') && entry?.text !== before.text + what)
            this.violated('P13', `${what} was typed, and the field holds "${entry?.text}"`);
        if (before.field && what === 'enter' && before.text !== '' && this.submitted !== before.submitted + 1)
            this.violated('P13', 'Enter did not send what was typed');
        return this._settle();
    }

    // With a click, an arrow key in the empty field, or a key on a button.
    _chose(what, {focus, field, text, active}) {
        if (!active || !this.ways)
            return false;
        const button = [this.ways._buttons.pin, this.ways._buttons.password].includes(focus);
        return what === 'pin' || what === 'password' || (what === 'left' || what === 'right') && field && text === '' ||
            (what === 'enter' || what === 'space') && button;
    }

    _press(symbol, char) {
        const event = {symbol, char, get_key_symbol: () => symbol, get_key_unicode: () => char};
        for (let actor = world.focus; actor && !actor._destroyed; actor = actor._parent) {
            if (actor !== stage && !actor.reactive)
                continue;
            if (actor.emit('key-press-event', event) || actor._keyPress?.(event) || actor.vfunc_key_press_event?.(event))
                return;
        }
    }

    _paste() {
        if (world.focus === this.prompt._entry.clutter_text && world.focus.reactive)
            world.focus.insert_text('12');
    }

    _tab() {
        const {_entry: entry} = this.prompt;
        const stops = [entry.clutter_text, ...Object.values(this.ways?._buttons ?? {}).filter(b => b.can_focus)]
            .filter(actor => actor.mapped);
        if (stops.length)
            world.focus = stops[(stops.indexOf(world.focus) + 1) % stops.length];
    }

    _field() {
        this.prompt._entry.grab_key_focus();
    }

    _tap() {
        world.tap.emit('tap');
    }

    _face(what, event) {
        const {face} = this;
        if (event === undefined) {
            this.ways._buttons.face.emit('clicked', 1);
        } else if (what === 'looks') {
            if (this.typing.reported)
                this.violated('P7', 'face starts again although someone typed');
            face.looking = true;
            this.jobControl = this.control;
            this.verifier.emit('info', SERVICE, 'Looking for you');
        } else if (what === 'off') {
            this._ends(SERVICE, ['info', 'it has been a while; use your PIN or password'], ['service-unavailable', '']);
        } else {
            this._ends(SERVICE, ['info', face.looking && !face.cancelled ? 'Face not recognized' : 'No face found']);
        }
    }

    _pin() {
        this.ways._buttons.pin.emit('clicked', 1);
    }

    _password() {
        this.ways._buttons.password.emit('clicked', 1);
    }

    _tessd(op, at, answer) {
        const request = world.requests.filter(r => r.op === op)[at];
        if (op === 'face_control' && !request.admitted && !request.closed && answer !== 'lost')
            this.control = request;
        if (answer === 'admit') {
            request.admitted = true;
            return; // The daemon holds the socket. Shell has not received the acknowledgement.
        }
        world.requests.splice(world.requests.indexOf(request), 1);
        const {typing, face} = this;
        let result = null;
        if (op === 'status') {
            this.answering = true;
            result = STATUS[answer];
            if (request.origin ? request.origin.ways === this.ways : !this.ways)
                this.length = result?.pin_length ?? null;
        } else if (op === 'face_control') {
            if (answer === 'ok' && !request.closed)
                result = {result: 'ok'};
        } else if (answer === 'ok') {
            result = {result: 'ok'};
            typing.tessd = op === 'face_cancel';
            if (op === 'face_cancel') {
                typing.lost = 0;
                typing.reported = typing.typed;
                if (face?.looking)
                    face.cancelled = true;
            }
        } else if (op === 'face_cancel') {
            typing.lost++;
        }
        request.answer(result && JSON.stringify(result));
    }

    _4() {
        Object.assign(this.typing, {tessd: false, reported: false});
    }

    _open() {
        const {opening} = this;
        this.opening = null;
        this.verifier = new UserVerifier();
        this.verifier.services = {};
        opening.resolve(this.verifier);
    }

    _connect() {
        const {callback, origin} = world.connecting.shift();
        callback({origin});
    }

    _ask(name) {
        const [question, secret] = QUESTIONS[name];
        this.password.question = question;
        this.password.answered = false;
        this.verifier.emit(secret ? 'secret-info-query' : 'info-query', PASSWORD, question);
    }

    _refuse() {
        this._ends(PASSWORD, ['problem', 'Sorry, password authentication didn’t work. Please try again.']);
    }

    _info() {
        this.verifier.emit('info', PASSWORD, 'Your PIN stopped working.');
    }

    _idle() {
        session.presence.emit('StatusChanged', 3);
    }

    _lock(...rest) {
        this.purpose = true;
        this.asked = false;
        if (rest.at(-1) === 'lock')
            session.login.emit('Lock');
        else
            this.shield.lock(true);
    }

    _sleep() {
        this.purpose = true;
        this.asked = false;
        session.manager.emit('prepare-for-sleep', true);
    }

    _wake() {
        session.manager.emit('prepare-for-sleep', false);
    }

    _active() {
        const {watch} = world;
        world.watch = null;
        watch.callback();
    }

    _notification() {
        this.dialog._notificationsBox.emit('wake-up-screen');
    }

    _disable() {
        this.disabled = true;
        this.extension.disable();
    }

    _rebase() {
        this.extension.disable();
        this._enable();
    }

    // Everything that decides what can happen from here on. Two sequences with the same state are continued only once.
    state() {
        const {dialog, prompt, shield, typing} = this;
        const ways = prompt?.tessWays;
        const verifier = prompt?._userVerifier;
        const names = new Map([[stage, 'stage'], [dialog, 'dialog'], [prompt, 'prompt'],
            [prompt?._entry?.clutter_text, 'field'], [prompt?._inactiveEntry?.clutter_text, 'other'],
            ...Object.entries(ways?._buttons ?? {}).map(([way, button]) => [button, way])]);
        const plain = object => object && Object.keys(object).filter(key => !SKIP.has(key)).map(key => {
            const value = object[key];
            if (value instanceof Set)
                return `${key}=${[...value].sort()}`;
            if (Array.isArray(value) && key === '_messageQueue')
                return `${key}=${value.map(m => m.text)}`;
            if (typeof value === 'number' && NUMBERS.test(key))
                return `${key}=${value > 0}`;
            return value === null || ['object', 'function'].includes(typeof value) ? `${key}${value === null}`
                : `${key}=${value}`;
        }).join();
        const actor = a => a && [a.text, a.reactive, a.opacity, a.visible, a.hint_text, a.checked, a.tessLabel?.text].join();
        return JSON.stringify([
            plain(shield), !!world.watch, sessionMode.currentMode, this.disabled, !!prompt?._cancelledRetries &&
                Math.min(prompt._cancelledRetries, 4),
            dialog && [dialog._activePage === dialog._clock, dialog._adjustment.value],
            plain(prompt), plain(verifier), plain(ways), names.get(world.focus) ?? !!world.focus,
            prompt && [actor(prompt._entry), actor(prompt._inactiveEntry), prompt._entry === prompt._passwordEntry,
                actor(prompt._message), this._ring],
            ways && [...Object.values(ways._buttons).map(actor), actor(ways._note), ways._row.visible],
            world.timers.map(t => [t.kind, t.delay, t.since && [t.since.text, t.since.entry === prompt?._entry,
                t.since.textChanges === world.textChanges, t.since.choices === this.choices]]),
            world.requests.map(r => [r.op, r.closed, !!r.admitted, r === this.control,
                r.origin?.name, r.origin?.tried, r.origin?.ways === ways]),
            this.liveControl, !!this.faceCanWin,
            world.connecting.map(c => c.cancellable.is_cancelled()),
            this.opening && !this.opening.cancellable.is_cancelled(), this.verifier?.services, this.answers,
            {...typing, typed: !!typing.typed, reported: !!typing.reported},
            this.length, this.purpose, this.asked, moduleState(), Math.min(this.countedPins, 3), Math.min(this.wrong, 3),
            this.sentPin, this.trail,
        ]);
    }
}
// Handles, names and counters that only grow. The state holds whether the timers behind the handles run.
const SKIP = new Set(['_handlers', '_failCounter', '_cancelledRetries', '_activationTime', '_tessIdle', '_transitions',
    'style_class', 'tessOwn', 'tessOpen']);
const NUMBERS = /Id$|^_timer$|^_tess(Pause|Retry)$/;

// What ways.js keeps between prompts, seen through a prompt that is not there.
function moduleState() {
    const seen = {};
    const buttons = Object.fromEntries(['face', 'pin', 'password'].map(way => [way, {}]));
    const probe = Object.create(Ways.prototype, {typed: {value: false}});
    Object.assign(probe, {
        _way: 'none', _buttons: buttons, _note: {text: '-'}, _present() {}, choose() {},
        _allow(way, yes) {
            seen[way] = yes;
        },
        _can: way => way === 'pin',
    });
    probe._apply();
    return [probe._shown, seen, buttons.face.visible, probe._toType(), startsWithFace()];
}
