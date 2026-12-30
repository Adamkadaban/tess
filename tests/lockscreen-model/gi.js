// Stand-ins for the C libraries under GNOME Shell: what Clutter, St, GLib, Gio and Gdm do as far as the unlock prompt
// notices. The rules for key focus, key events and ClutterText were read in mutter 48.7 and St 48.7. No code was copied.
//
// Time does not pass by itself. Timers, requests to tessd and answers of GDM wait in `world` until an event lets one
// of them happen.

export const world = {
    now: 1,
    nextId: 1,
    timers: [], // {id, due, delay, kind, callback}
    requests: [], // to tessd: {id, op, origin, answer}
    connecting: [],
    textChanges: 0,
    watch: null, // GNOME waits for the user to become active
    focus: null,
    problems: [],
    spoken: [], // by the screen reader
    gdm: null,
    files: new Map(),
    origin: '',
    problem(kind, detail) {
        this.problems.push({kind, detail: String(detail?.stack ?? detail)});
    },
};

// Which file of the extension called, if it did.
const caller = () => {
    const frames = new Error().stack.split('\n').slice(1).filter(line => !/lockscreen-model\/(gi|shell)\.js/.test(line));
    return /tess-face@[^/]*\/(ways|extension)\.js/.exec(frames[0])?.[1];
};
// GJS prints a critical warning and does nothing when a destroyed actor is used.
function usable(object, what) {
    if (object._destroyed && caller())
        world.problem('destroyed', new Error(`${object.constructor.name}.${what} after it was destroyed`));
    return !object._destroyed;
}

const cached = make => {
    const cache = new Map();
    return name => {
        if (!cache.has(name))
            cache.set(name, make(name));
        return cache.get(name);
    };
};
const snake = cached(name => name.replace(/-/g, '_').replace(/[A-Z]/g, c => `_${c.toLowerCase()}`));
const kebab = cached(name => snake(name).replace(/_/g, '-'));

class GObjectObject {
    constructor(...args) {
        this._handlers = null;
        this._init(...args);
    }

    _init(params) {
        this.set(params);
    }

    set(params) {
        for (const name in params ?? {}) {
            if (params[name] !== undefined)
                this[snake(name)] = params[name];
        }
    }

    connect(signal, callback, after = false) {
        const id = world.nextId++;
        (this._handlers ??= []).push({id, signal: signal.replace(/_/g, '-'), callback, after});
        return id;
    }

    connect_after(signal, callback) {
        return this.connect(signal, callback, true);
    }

    disconnect(id) {
        const handler = this._handlers?.find(h => h.id === id);
        if (handler) {
            handler.gone = true;
            this._handlers = this._handlers.filter(h => h !== handler);
        }
    }

    connectObject(...args) {
        return connectObject(this, ...args);
    }

    disconnectObject(object) {
        return disconnectObject(this, object);
    }

    // Events stop at the first handler that says so.
    emit(signal, ...args) {
        return this._emit(signal, args, false) || this._emit(signal, args, true);
    }

    _emit(signal, args, after) {
        if (!this._handlers)
            return false;
        for (const handler of this._handlers.filter(h => h.signal === signal && h.after === after)) {
            if (handler.gone)
                continue;
            try {
                if (handler.callback(this, ...args) === true && signal.endsWith('-event'))
                    return true;
            } catch (e) {
                world.problem('exception', e);
            }
        }
        return false;
    }

    notify(name) {
        if (this._handlers)
            this.emit(`notify::${kebab(name)}`, {name: kebab(name)});
    }

    bind_property(from, target, to, flags = 0) {
        [from, to] = [snake(from), snake(to)];
        const copy = () => (target[to] = flags & 4 ? !this[from] : this[from]);
        this.connect(`notify::${kebab(from)}`, copy);
        if (flags & 2)
            copy();
    }

    run_dispose() {
        this._handlers = null;
    }
}

// Properties that tell others when they change.
function properties(type, defaults) {
    for (const [name, initial] of Object.entries(defaults)) {
        const key = `$${name}`;
        type.prototype[key] = initial;
        Object.defineProperty(type.prototype, name, {
            configurable: true,
            get() {
                return this[key];
            },
            set(value) {
                if (!usable(this, name) || this[key] === value)
                    return;
                this[key] = value;
                this[`$${name}Changed`]?.(value);
                this.notify(name);
            },
        });
    }
}

let connectObject, disconnectObject;
export const useSignalTracker = tracker => {
    ({connectObject, disconnectObject} = tracker);
    tracker.registerDestroyableType(Actor);
};

export const GObject = {
    Object: GObjectObject,
    registerClass: (...args) => args.at(-1),
    signals: Symbol('signals'),
    TYPE_UINT: 'uint',
    TYPE_STRING: 'string',
    ConnectFlags: {DEFAULT: 0, AFTER: 1, SWAPPED: 2},
    BindingFlags: {DEFAULT: 0, BIDIRECTIONAL: 1, SYNC_CREATE: 2, INVERT_BOOLEAN: 4},
    type_is_a: (type, base) => type === base || type.prototype instanceof base,
    signal_lookup: () => 1,
    NotImplementedError: class extends Error {},
};

class GLibError extends Error {
    constructor(domain, code, message) {
        const limit = Error.stackTraceLimit;
        Error.stackTraceLimit = 0; // Collecting it takes longer than everything else.
        super(message);
        Error.stackTraceLimit = limit;
        Object.assign(this, {domain, code});
    }

    matches(domain, code) {
        return this.domain === domain && this.code === code;
    }
}

export const GLib = {
    PRIORITY_DEFAULT: 0,
    SOURCE_REMOVE: false,
    SOURCE_CONTINUE: true,
    USEC_PER_SEC: 1000000,
    Error: GLibError,
    Source: {set_name_by_id() {}},
    timeout_add(priority, delay, callback) {
        const kind = caller() ?? 'gnome';
        const id = world.nextId++;
        const timer = {id, due: world.now + delay, delay, kind, callback};
        world.timers.push(timer);
        world.timerAdded?.(timer);
        return id;
    },
    source_remove(id) {
        const at = world.timers.findIndex(t => t.id === id);
        if (at < 0)
            world.problem('timer', new Error(`source_remove(${id}): there is no such timer`));
        else
            world.timers.splice(at, 1);
        return at >= 0;
    },
    get_user_name: () => 'me',
    get_user_state_dir: () => '/state',
    build_filenamev: parts => parts.join('/'),
    path_get_dirname: path => path.slice(0, path.lastIndexOf('/')),
    mkdir_with_parents: () => 0,
    file_get_contents(path) {
        if (!world.files.has(path))
            throw new GLibError('file', 4, `${path} does not exist`);
        return [true, new TextEncoder().encode(world.files.get(path))];
    },
    Bytes: class {
        constructor(data) {
            this.data = data;
        }
    },
    get_monotonic_time: () => world.now * 1000,
    dgettext: (domain, text) => text,
    unichar_isgraph: c => /[^\s]/u.test(c),
    file_test: () => false,
    FileTest: {EXISTS: 0},
};

class Settings extends GObjectObject {
    get_boolean(key) {
        return key === 'enable-password-authentication' || key === 'lock-enabled';
    }

    get_uint() {
        return 0;
    }

    get_int() {
        return 3;
    }
}

class Cancellable extends GObjectObject {
    _init() {
        this._waiting = [];
        this._cancelled = false;
    }

    is_cancelled() {
        return this._cancelled;
    }

    cancel() {
        this._cancelled = true;
        for (const reject of this._waiting.splice(0))
            reject(new GLibError(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED, 'Operation was cancelled'));
    }
}

class SocketClient extends GObjectObject {
    connect_async(address, cancellable, callback) {
        world.connecting.push({callback: result => callback(this, result), origin: world.origin, cancellable});
    }

    connect_finish({origin}) {
        const request = {id: world.nextId++, op: null, origin, answer: null, closed: false};
        const close = () => { request.closed = true; };
        return {
            get_output_stream: () => ({write_all: text => (request.op = JSON.parse(text).op)}),
            get_input_stream: () => request,
            get_socket: () => ({close}),
            close,
        };
    }
}

class DataInputStream extends GObjectObject {
    read_line_async(priority, cancellable, callback) {
        this.base_stream.answer = line => callback(this, line);
        world.requests.push(this.base_stream);
    }

    read_line_finish_utf8(line) {
        if (line === null)
            throw new GLibError(Gio.IOErrorEnum, Gio.IOErrorEnum.TIMED_OUT, 'Socket I/O timed out');
        return [line, line.length];
    }
}

export const Gio = {
    IOErrorEnum: {FAILED: 0, CANCELLED: 19, TIMED_OUT: 24},
    DBusError: {ACCESS_DENIED: 9, SERVICE_UNKNOWN: 2, SPAWN_FAILED: 24},
    DBusInterfaceInfo: {new_for_xml: () => ({name: ''})},
    _promisify() {},
    Settings,
    Cancellable,
    SocketClient,
    DataInputStream,
    UnixSocketAddress: {new: path => ({path})},
    FileCreateFlags: {PRIVATE: 1},
    File: {
        new_for_path: path => ({
            replace_contents_bytes_async({data}, ...args) {
                world.files.set(path, new TextDecoder().decode(data));
                args.at(-1)(this, null);
            },
            replace_contents_finish: () => [true, ''],
        }),
    },
    icon_new_for_string: path => ({path}),
};

// Clutter

class Actor extends GObjectObject {
    _init(params) {
        this.children = [];
        this._parent = null;
        this._transitions = null;
        super._init(params);
        if (this.on_key_press_event)
            this.connect('key-press-event', (_, event) => this.on_key_press_event(event));
    }

    get_parent() {
        return this._parent;
    }

    get_children() {
        return [...this.children];
    }

    contains(actor) {
        for (; actor; actor = actor._parent) {
            if (actor === this)
                return true;
        }
        return false;
    }

    get mapped() {
        for (let actor = this; actor; actor = actor._parent) {
            if (!actor.visible)
                return false;
            if (actor === stage)
                return true;
        }
        return false;
    }

    is_mapped() {
        return this.mapped;
    }

    $visibleChanged(visible) {
        if (!visible)
            this._loseFocus();
    }

    _loseFocus() {
        if (world.focus && this.contains(world.focus))
            world.focus = null;
    }

    add_child(child) {
        this.insert_child_at_index(child, this.children.length);
    }

    insert_child_at_index(child, index) {
        if (!usable(this, 'add_child') || child._parent)
            return;
        child._parent = this;
        this.children.splice(index, 0, child);
    }

    insert_child_above(child, sibling) {
        this.insert_child_at_index(child, this.children.indexOf(sibling) + 1);
    }

    insert_child_below(child, sibling) {
        this.insert_child_at_index(child, this.children.indexOf(sibling));
    }

    remove_child(child) {
        child._loseFocus();
        this.children.splice(this.children.indexOf(child), 1);
        child._parent = null;
    }

    replace_child(old, child) {
        const at = this.children.indexOf(old);
        this.remove_child(old);
        this.insert_child_at_index(child, at);
    }

    destroy_all_children() {
        for (const child of this.get_children())
            child.destroy();
    }

    destroy() {
        if (this._destroying)
            return;
        this._destroying = true;
        if (world.focus === this)
            world.focus = null;
        this._emit('destroy', [], false);
        this.destroy_all_children();
        this._emit('destroy', [], true);
        this._parent?.remove_child(this);
        this.remove_all_transitions();
        this._handlers = null;
        this._destroyed = true;
    }

    grab_key_focus() {
        if (usable(this, 'grab_key_focus') && stage.contains(this) && world.focus !== this) {
            world.focus = this;
            this.emit('key-focus-in');
        }
    }

    show() {
        this.visible = true;
    }

    hide() {
        this.visible = false;
    }

    // The end is reached at once. Only what waits for it is kept back.
    ease(params) {
        if (!usable(this, 'ease'))
            return;
        const {duration, onComplete, onStopped, mode, delay, repeatCount, ...target} = params;
        const [name] = Object.keys(target);
        this.remove_transition(name);
        this.set(target);
        if (!duration || !this.mapped)
            onComplete?.();
        else if (onComplete || repeatCount === -1)
            this._addTransition(name, duration, repeatCount === -1 ? null : onComplete);
    }

    _addTransition(name, duration, done) {
        const transition = {timer: 0};
        if (done) {
            transition.timer = world.nextId++;
            world.timers.push({id: transition.timer, due: world.now + duration, delay: duration, kind: 'gnome', callback: () => {
                this._transitions.delete(name);
                done();
                return false;
            }});
        }
        (this._transitions ??= new Map()).set(name, transition);
    }

    remove_transition(name) {
        const transition = this._transitions?.get(name);
        if (!transition)
            return;
        this._transitions.delete(name);
        world.timers = world.timers.filter(t => t.id !== transition.timer);
    }

    remove_all_transitions() {
        if (!usable(this, 'remove_all_transitions'))
            return;
        for (const name of [...this._transitions?.keys() ?? []])
            this.remove_transition(name);
    }

    set_size(width, height) {
        this.set({width, height});
    }

    set_content(content) {
        this.content = content;
    }

    set_pivot_point() {}

    // Where it really is. While it waits to be placed again, `y` is 0, as in Clutter.
    get_allocation_box() {
        const {top = this.y} = this;
        return {x1: 0, y1: top, x2: this.width, y2: top + this.height};
    }

    add_constraint() {}

    add_action() {}

    get_effect() {}

    [Symbol.iterator]() {
        return this.get_children()[Symbol.iterator]();
    }

    set_child_above_sibling() {}

    navigate_focus() {}

    get_context() {
        return context;
    }

    get_accessible() {
        return {emit: (signal, text) => world.spoken.push(text)};
    }
}
properties(Actor, {visible: true, reactive: false, opacity: 255});
Object.assign(Actor.prototype, {x: 0, y: 0, width: 10, height: 10, translation_y: 0});

class Text extends Actor {
    _init(params) {
        super._init(params);
        this.editable ??= false;
    }

    $textChanged() {
        if (this.editable)
            world.textChanges++;
        this.emit('text-changed');
    }

    // The caret always stays at the end.
    insert_text(text) {
        this.text += text;
    }

    insert_unichar(char) {
        this.text += char;
    }

    delete_selection() {}

    get_cursor_position() {
        return -1;
    }

    activate() {
        if (usable(this, 'activate'))
            this.emit('activate');
        return true;
    }

    _keyPress({symbol, char}) {
        if (!this.editable)
            return false;
        if (symbol === Clutter.KEY_Return)
            return this.activate();
        if (symbol === Clutter.KEY_BackSpace)
            this.text = this.text.slice(0, -1);
        else if (char)
            this.text += char;
        else
            return symbol === Clutter.KEY_Left || symbol === Clutter.KEY_Right;
        return true;
    }
}
properties(Text, {text: ''});

const keyboard = {get_keymap: () => new GObjectObject(), touch_mode: false, connectObject() {}};
const context = {get_backend: () => ({get_default_seat: () => keyboard})};

export const Clutter = {
    Actor,
    Text,
    LayoutManager: class extends GObjectObject {},
    BinLayout: class extends GObjectObject {},
    BindConstraint: class extends GObjectObject {},
    TapAction: class extends GObjectObject {
        _init() {
            world.tap = this;
        }
    },
    ActorAlign: {FILL: 0, START: 1, CENTER: 2, END: 3},
    Orientation: {HORIZONTAL: 0, VERTICAL: 1},
    GrabState: {NONE: 0, POINTER: 1, KEYBOARD: 2, ALL: 3},
    EventType: {MOTION: 3},
    AnimationMode: {LINEAR: 1, EASE_OUT_QUAD: 3, EASE_OUT_CUBIC: 6},
    BindCoordinate: {WIDTH: 0},
    EVENT_STOP: true,
    EVENT_PROPAGATE: false,
    KEY_Return: 0xff0d,
    KEY_KP_Enter: 0xff8d,
    KEY_ISO_Enter: 0xfe34,
    KEY_Escape: 0xff1b,
    KEY_BackSpace: 0xff08,
    KEY_Tab: 0xff09,
    KEY_Left: 0xff51,
    KEY_Right: 0xff53,
    KEY_space: 0x20,
    KEY_Shift_L: 0xffe1,
    KEY_Shift_R: 0xffe2,
    KEY_Shift_Lock: 0xffe6,
    KEY_Caps_Lock: 0xffe5,
};

// St

class Widget extends Actor {
    _init(params) {
        this._classes = new Set();
        super._init(params);
    }

    add_style_class_name(name) {
        if (usable(this, 'add_style_class_name'))
            this._classes.add(name);
    }

    remove_style_class_name(name) {
        if (usable(this, 'remove_style_class_name'))
            this._classes.delete(name);
    }

    add_style_pseudo_class(name) {
        this.add_style_class_name(`:${name}`);
    }

    remove_style_pseudo_class(name) {
        this.remove_style_class_name(`:${name}`);
    }
}

class BoxLayout extends Widget {}

class Bin extends Widget {
    get child() {
        return this.children[0] ?? null;
    }

    set child(child) {
        for (const old of this.get_children())
            this.remove_child(old);
        if (child)
            this.add_child(child);
    }

    get_child() {
        return this.child;
    }

    set_child(child) {
        this.child = child;
    }
}

class Label extends Widget {
    _init(params) {
        this.clutter_text = new Text();
        super._init(params);
    }
}
properties(Label, {text: ''});

class Button extends Bin {
    _init(params) {
        super._init({reactive: true, ...params});
    }

    _keyPress({symbol}) {
        if (symbol !== Clutter.KEY_Return && symbol !== Clutter.KEY_space)
            return false;
        this.emit('clicked', 1);
        return true;
    }
}
properties(Button, {checked: false});

class Entry extends Widget {
    _init(params) {
        this.clutter_text = new Text({reactive: true, editable: true});
        super._init({reactive: true, ...params});
        this.add_child(this.clutter_text);
    }

    get clutterText() {
        return this.clutter_text;
    }

    get text() {
        return this.clutter_text.text;
    }

    set text(text) {
        this.clutter_text.text = text;
    }

    get_text() {
        return this.text;
    }

    set_text(text) {
        this.text = text;
    }

    $reactiveChanged(reactive) {
        this.clutter_text.reactive = reactive;
        if (!reactive && world.focus === this.clutter_text)
            world.focus = null;
    }

    grab_key_focus() {
        this.clutter_text.grab_key_focus();
    }
}

class PasswordEntry extends Entry {}
PasswordEntry.prototype.show_peek_icon = true;

class Adjustment extends Actor {
    // Shows the prompt at once, but hides it only at the end.
    ease(value, {duration, onComplete}) {
        this.remove_transition('value');
        if (value > 0) {
            this.value = value;
            return;
        }
        this._addTransition('value', duration, () => {
            this.value = value;
            onComplete?.();
        });
    }
}
properties(Adjustment, {value: 0});

const theme = {scaleFactor: 1, scale_factor: 1, connectObject() {}};

export const St = {
    Widget,
    BoxLayout,
    Bin,
    Label,
    Button,
    Entry,
    PasswordEntry,
    Adjustment,
    Icon: class extends Widget {},
    ScrollView: class extends Bin {},
    DrawingArea: class extends Widget {},
    SpinnerContent: class extends GObjectObject {},
    ThemeContext: {get_for_stage: () => theme},
    Clipboard: {get_default: () => ({set_text() {}})},
    ClipboardType: {PRIMARY: 0, CLIPBOARD: 1},
    ButtonMask: {ONE: 1, TWO: 2, THREE: 4},
    Side: {TOP: 0},
    DirectionType: {TAB_FORWARD: 0},
};

export const stage = new Widget({height: 1000});
Object.defineProperty(stage, 'key_focus', {get: () => world.focus});
stage.get_key_focus = () => world.focus;
globalThis.global = {
    stage,
    screen_height: 1000,
    set_runtime_state() {},
    connect_after(signal, callback) {
        this.shutdown = callback;
    },
    backend: {
        get_core_idle_monitor: () => ({
            add_idle_watch: () => 1,
            add_user_active_watch(callback) {
                world.watch = {id: world.nextId++, callback};
                return world.watch.id;
            },
            remove_watch(id) {
                if (world.watch?.id === id)
                    world.watch = null;
            },
        }),
        get_cursor_tracker: () => ({set_pointer_visible() {}}),
        get_monitor_manager: () => ({connectObject() {}}),
    },
};

export const Shell = {
    ActionMode: {NONE: 0, POPUP: 1, UNLOCK_SCREEN: 2},
    Stack: class extends Widget {},
    util_translate_time_string: text => text,
};
export const Atk = {Role: {RADIO_BUTTON: 0, WINDOW: 1}, Live: {POLITE: 1, ASSERTIVE: 2}};
export const Pango = {EllipsizeMode: {NONE: 0}};
export const GnomeDesktop = {
    WallClock: class extends GObjectObject {
        clock = '12:00';
    },
};
const user = {
    is_loaded: true,
    get_icon_file: () => null,
    get_real_name: () => 'Me',
    get_user_name: () => 'me',
    connectObject() {},
    password_mode: 0,
};
export const AccountsService = {
    UserPasswordMode: {REGULAR: 0, NONE: 2},
    UserManager: {get_default: () => ({get_user: () => user, can_switch: () => false, has_multiple_users: false})},
};

// GDM. What its services do is up to the events in world.js.

const pending = (cancellable, waiting) => new Promise((resolve, reject) => {
    cancellable._waiting.push(reject);
    waiting({resolve, reject});
});

export class UserVerifier extends GObjectObject {
    call_begin_verification_for_user(service, name, cancellable) {
        return pending(cancellable, answer => world.gdm.start(this, service, answer));
    }

    call_answer_query(service, answer) {
        world.gdm.answered(this, service, answer);
    }

    call_cancel_sync() {
        world.gdm.cancelled(this);
    }

    // GDM ends a session whose client is gone.
    run_dispose() {
        super.run_dispose();
        world.gdm.cancelled(this);
    }
}

export const Gdm = {
    UserVerifierChoiceList: {interface_info: () => ({name: ''})},
    UserVerifierProxy: UserVerifier,
    Client: class extends GObjectObject {
        set_enabled_extensions() {}

        open_reauthentication_channel(name, cancellable) {
            return pending(cancellable, answer => world.gdm.opens({...answer, cancellable}));
        }
    },
    goto_login_session_sync() {},
};

export const Meta = {is_wayland_compositor: () => true};
export const Graphene = {Point: class {}};
