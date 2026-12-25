// Stand-ins for the modules of GNOME Shell that the unlock prompt only touches.

import {GObject, St, stage, world} from './gi.js';

class Emitter {
    connect() {
        return 1;
    }

    disconnect() {}

    connectObject() {}

    disconnectObject() {}
}

globalThis._ = text => text;
globalThis.N_ = text => text;
globalThis.log = () => {};
globalThis.logError = (error, where) => {
    if (!world.expected?.(error, where))
        world.problem('exception', error);
};

class Signals {
    connect(name, callback) {
        const id = world.nextId++;
        (this._connections ??= []).push({id, name, callback});
        return id;
    }

    disconnect(id) {
        this._connections = this._connections?.filter(c => c.id !== id);
    }

    emit(name, ...args) {
        for (const c of (this._connections ?? []).filter(x => x.name === name)) {
            try {
                if (this._connections.includes(c) && c.callback(this, ...args) === true)
                    break;
            } catch (e) {
                world.problem('exception', e);
            }
        }
    }
}
globalThis.imports = {
    _gi: {},
    signals: {
        addSignalMethods(prototype) {
            for (const name of ['connect', 'disconnect', 'emit'])
                prototype[name] = Signals.prototype[name];
        },
    },
};

const uiGroup = new St.Widget();
stage.add_child(uiGroup);

// The parts of the session that lock the screen. The events in world.js use them.
export const session = {};

class SessionPart extends GObject.Object {
    connectSignal(name, callback) {
        this.connect(name, (_, ...args) => callback(this, 'sender', args));
    }
}

class Lightbox extends St.Bin {
    _init() {
        super._init({opacity: 0, visible: false});
        uiGroup.add_child(this);
        this.active = false;
    }

    lightOn(duration) {
        this.show();
        this.remove_all_transitions();
        this.opacity = 0;
        this.ease({opacity: 255, duration, onComplete: () => this._become(true)});
    }

    lightOff() {
        this.remove_all_transitions();
        this._become(false);
        this.hide();
    }

    _become(active) {
        this.active = active;
        this.notify('active');
    }
}

export const sessionMode = {
    currentMode: 'user',
    isGreeter: false,
    unlockDialog: null,
    pushMode(mode) {
        this.currentMode = mode;
        this.changed?.();
    },
    popMode() {
        this.currentMode = 'user';
        this.changed?.();
    },
};

class ExtensionBase {
    constructor(metadata) {
        this.metadata = metadata;
    }

    get path() {
        return this.metadata.path;
    }
}

const noCredentials = () => Object.assign(new Emitter(), {token: null});

export const modules = {
    'extensions/sharedInternals.js': {
        ExtensionBase,
        GettextWrapper: class {
            defineTranslationFunctions() {
                return {};
            }
        },
    },
    'gdm/oVirt.js': {SERVICE_NAME: 'gdm-ovirtcred', getOVirtCredentialsManager: noCredentials},
    'gdm/vmware.js': {SERVICE_NAME: 'gdm-vmwcred', getVmwareCredentialsManager: noCredentials},
    'misc/animationUtils.js': {wiggle() {}, adjustAnimationTime: time => time},
    'misc/dateUtils.js': {formatDateWithCFormatString: () => ''},
    'misc/errorUtils.js': {
        logErrorUnlessCancelled(error) {
            if (error.message !== 'Operation was cancelled')
                globalThis.logError(error);
        },
    },
    'misc/fileUtils.js': {loadInterfaceXML: () => ''},
    'misc/gnomeSession.js': {
        PresenceStatus: {AVAILABLE: 0, IDLE: 3},
        Presence: class extends SessionPart {
            _init() {
                session.presence = this;
            }
        },
    },
    'misc/loginManager.js': {
        getLoginManager: () => (session.manager = Object.assign(new SessionPart(), {
            getCurrentSessionProxy: async () => (session.login = Object.assign(new SessionPart(), {
                Active: true,
                SetLockedHintAsync: async () => {},
            })),
            inhibit: async () => ({close() {}}),
        })),
    },
    'misc/smartcardManager.js': {getSmartcardManager: () => new Emitter()},
    'ui/background.js': {BackgroundManager: null},
    'ui/boxpointer.js': {PopupAnimation: {FULL: 1}},
    'ui/layout.js': {MonitorConstraint: class {}},
    'ui/lightbox.js': {Lightbox},
    'ui/main.js': {
        sessionMode,
        notifyError: globalThis.logError,
        uiGroup,
        layoutManager: {monitors: [], primaryIndex: 0, connectObject() {}, screenShieldGroup: null},
        ctrlAltTabManager: {addGroup() {}},
        messageTray: {getSources: () => [], connectObject() {}},
        keyboard: {maybeHandleEvent: () => false},
        pushModal: () => ({get_seat_state: () => 3}),
        popModal() {},
        screenShield: null,
        extensionManager: {},
    },
    'ui/messageTray.js': {
        PrivacyScope: {SYSTEM: 1},
        State: {HIDDEN: 0, SHOWING: 1, SHOWN: 2, HIDING: 3},
        Urgency: {CRITICAL: 3},
    },
    'ui/overview.js': {ANIMATION_TIME: 250},
    'ui/popupMenu.js': {
        PopupMenu: class extends Emitter {
            actor = new St.Widget();

            addMenuItem() {}

            destroy() {
                this.actor.destroy();
            }
        },
        PopupMenuItem: class extends Emitter {},
        PopupMenuManager: class {
            addMenu() {}
        },
    },
    'ui/shellDBus.js': {ScreenSaverDBus: class {}},
    'ui/swipeTracker.js': {SwipeTracker: Emitter},
};
