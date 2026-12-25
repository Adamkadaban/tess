// Runs GNOME Shell's own JavaScript in Node. Modules of GNOME that matter for the prompt are GNOME's files, from
// GNOME_SHELL_JS (see fetch-gnome.sh). Everything else, and all of the C side, comes from gi.js and shell.js.

import {register} from 'node:module';
import {fileURLToPath, pathToFileURL} from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(here, '../..');
export const GNOME = path.resolve(process.env.GNOME_SHELL_JS ?? path.join(ROOT, 'target/gnome-shell-48.7/js'));
export const EXTENSION = path.resolve(
    process.env.TESS_EXTENSION ?? path.join(ROOT, 'gnome/tess-face@adamkadaban.github.io'));

const hooks = `
const REAL = new Set(['gdm/authPrompt.js', 'gdm/util.js', 'gdm/batch.js', 'gdm/authList.js', 'ui/unlockDialog.js', 'ui/screenShield.js',
    'ui/shellEntry.js', 'ui/userWidget.js', 'ui/animation.js', 'misc/params.js', 'misc/signals.js',
    'misc/signalTracker.js', 'extensions/extension.js']);
let at;
export async function initialize(data) { at = data; }
const standin = (file, name) => ({url: 'standin:' + file + '/' + name, format: 'module', shortCircuit: true});
export async function resolve(specifier, context, next) {
    if (specifier.startsWith('gi://'))
        return standin('gi', specifier.slice(5).split('?')[0]);
    let module = null;
    if (specifier.startsWith('resource:///org/gnome/shell/'))
        module = specifier.slice('resource:///org/gnome/shell/'.length);
    else if (context.parentURL?.startsWith(at.gnome) && specifier.startsWith('.'))
        module = new URL(specifier, context.parentURL).href.slice(at.gnome.length);
    if (module !== null)
        return REAL.has(module) ? {url: at.gnome + module, format: 'module', shortCircuit: true}
            : standin('shell', module);
    if (context.parentURL?.startsWith(at.extension) || specifier.startsWith(at.extension))
        return {url: new URL(specifier, context.parentURL).href, format: 'module', shortCircuit: true};
    return next(specifier, context);
}
export async function load(url, context, next) {
    if (!url.startsWith('standin:'))
        return next(url, context);
    const [, file, name] = /^standin:(gi|shell)\\/(.*)$/.exec(url);
    if (file === 'gi')
        return {format: 'module', shortCircuit: true,
            source: 'import * as all from ' + JSON.stringify(at.gi) + '; export default all.' + name + ';'};
    return {format: 'module', shortCircuit: true, source: 'import {modules} from ' + JSON.stringify(at.shell) +
        '; const m = modules[' + JSON.stringify(name) + '];' +
        at.names[name].map(n => 'export let ' + n + ' = m.' + n + ';').join('') +
        // Each run has a screen shield of its own.
        (name === 'ui/main.js' ? 'm.useShield = s => (screenShield = s);' : '')};
}`;

const names = {
    'extensions/sharedInternals.js': ['ExtensionBase', 'GettextWrapper'],
    'gdm/oVirt.js': ['SERVICE_NAME', 'getOVirtCredentialsManager'],
    'gdm/vmware.js': ['SERVICE_NAME', 'getVmwareCredentialsManager'],
    'misc/animationUtils.js': ['wiggle', 'adjustAnimationTime'],
    'misc/dateUtils.js': ['formatDateWithCFormatString'],
    'misc/errorUtils.js': ['logErrorUnlessCancelled'],
    'misc/fileUtils.js': ['loadInterfaceXML'],
    'misc/gnomeSession.js': ['Presence', 'PresenceStatus'],
    'misc/loginManager.js': ['getLoginManager'],
    'misc/smartcardManager.js': ['getSmartcardManager'],
    'ui/background.js': ['BackgroundManager'],
    'ui/boxpointer.js': ['PopupAnimation'],
    'ui/layout.js': ['MonitorConstraint'],
    'ui/lightbox.js': ['Lightbox'],
    'ui/main.js': ['sessionMode', 'notifyError', 'uiGroup', 'layoutManager', 'ctrlAltTabManager', 'messageTray', 'keyboard', 'pushModal', 'popModal',
        'screenShield', 'extensionManager'],
    'ui/messageTray.js': ['PrivacyScope', 'State', 'Urgency'],
    'ui/overview.js': ['ANIMATION_TIME'],
    'ui/popupMenu.js': ['PopupMenu', 'PopupMenuItem', 'PopupMenuManager'],
    'ui/shellDBus.js': ['ScreenSaverDBus'],
    'ui/swipeTracker.js': ['SwipeTracker'],
};

const url = file => pathToFileURL(file).href;
register(`data:text/javascript,${encodeURIComponent(hooks)}`, {
    parentURL: import.meta.url,
    data: {
        gnome: `${url(GNOME)}/`,
        extension: `${url(EXTENSION)}/`,
        gi: url(path.join(here, 'gi.js')),
        shell: url(path.join(here, 'shell.js')),
        names,
    },
});
export const extensionModule = name => import(`${url(EXTENSION)}/${name}`);
export const gnomeModule = name => import(`resource:///org/gnome/shell/${name}`);
