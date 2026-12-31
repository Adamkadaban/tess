// Breaks the extension on purpose, one way at a time. The tests must notice each, and for the right reason.

import {execFile, spawnSync} from 'node:child_process';
import fs from 'node:fs';
import {availableParallelism} from 'node:os';
import path from 'node:path';
import {promisify} from 'node:util';

import {EXTENSION, ROOT} from './loader.js';

const MUTANTS = [
    ['choose() does not stop the timer', /P12: 12 was sent by itself, but something else was chosen/, 'ways.js',
        'choose(way) {\n        this._stopTimer();', 'choose(way) {'],
    ['a change of the text does not stop the timer', /P12: \d+ was sent by itself, but/, 'ways.js',
        'return;\n        this._stopTimer();\n        const {text} = entry;', 'return;\n        const {text} = entry;'],
    ['the PIN is sent before PAM asks', /P12: 12 was sent by itself, but nobody asked yet/, 'ways.js',
        'this._active && asked && this._way', 'this._active && this._way'],
    ['any question gets the PIN', /P12: 12 was sent by itself and answers "Password: "/, 'extension.js',
        "!foreign && question.startsWith('PIN')", '!foreign'],
    ['half the grace period', /P12: 12 was sent by itself, but it waited only 100 ms/, 'ways.js',
        'GRACE_MS = 200', 'GRACE_MS = 100'],
    ['wrong PINs are not counted', /P18: 12 was sent by itself|note: it says "", but only Enter sends the PIN/, 'ways.js',
        'wrongPins++;', ';'],
    ['a wrong PIN counts only when PAM says so', /P18: 12 was sent by itself after 3 wrong PINs/, 'ways.js',
        "        if (this._tried === 'pin')\n            wrongPins++;\n", '',
        'const tried = this._tried;', "const tried = this._tried;\n        if (tried === 'pin' && !this.foreign)\n            wrongPins++;"],
    ['unlocking does not clear the count', /not ok \d+ - P18: (face clears|unlocking starts)/, 'ways.js',
        'succeeded(service) {\n        wrongPins = 0;', 'succeeded(service) {'],
    ['a new prompt forgets the wrong PINs', /P18: 12 was sent by itself after 3 wrong PINs/, 'ways.js',
        'begin() {', 'begin() {\n        wrongPins = 0;'],
    ['the buttons take the keyboard with them', /P13: PAM asks, and the field has lost the keyboard/, 'ways.js',
        'if (!this._active && focus && this._row.contains(focus))', 'if (false)'],
    ['face hides what is typed', /P13: PAM asks, and the field does not show what is typed/, 'ways.js',
        "if (this._way === 'face')\n            this.choose(/", "if (false)\n            this.choose(/"],
    ['typing does not close the live socket', /P7: someone types, and tessd does not know/, 'extension.js',
        'this._tessLook = null;\n                closeControl(this);', 'this._tessLook = null;'],
    ['typing is not told to tessd', /not ok \d+ - P7: typing after face was chosen again reaches tessd last/, 'extension.js',
        'tell(async () => {', 'Promise.resolve(async () => {'],
    ['losing two notifications discards the password', /P22: stopping face discarded the password conversation/, 'extension.js',
        "                        await ask('face_cancel');",
        "                        if ((await ask('face_cancel'))?.result !== 'ok') this._cancelAndReset();"],
    ['choosing PIN does not stop face', /P7: someone chose to type, and tessd does not know/, 'ways.js',
        '            this._lookAgain();\n        else\n            this._verifier.tessStop?.();', '            this._lookAgain();'],
    ['face starts although someone chose PIN', /P7: someone chose to type, and tessd does not know/, 'ways.js',
        "this.touched = way !== 'face';", ''],
    ['a choice of the code stops face', /not ok \d+ - a choice that nobody made does not stop face/, 'ways.js',
        "        if (way === 'face')\n            this._prompt._entry.text = '';",
        "        if (way === 'face')\n            this._prompt._entry.text = '';\n        else\n            this._verifier.tessStop?.();"],
    ['nobody hears that Enter is needed', /note: it says "", but only Enter sends the PIN/, 'ways.js',
        "return waits ? 'Press Enter to unlock.' : '';", "return '';"],
    ['every digit is announced', /not ok \d+ - P18: and typing says it once/, 'ways.js',
        '        this.say(this._hint);\n        if (this._way', "        this.say('');\n        this.say(this._hint);\n        if (this._way"],
    ['a lockout changes what digits mean', /not ok \d+ - after a password with tessd saying "noPin"/, 'ways.js',
        "this._tried === 'pin' || this._can('pin') ? this._tried : last.typed", 'this._tried'],
    ['face starts although the PIN was used last', /not ok \d+ - after a PIN, the next prompt starts with it/, 'ways.js',
        'this.touched = this.typed || !last.face;', 'this.touched = this.typed;'],
    ['a PIN that was needed counts', /not ok \d+ - but not after one that was needed/, 'ways.js',
        "face: last.face && !this._can('face'),", 'face: false,'],
    ['face does not count', /not ok \d+ - after face, the next prompt starts with it/, 'ways.js',
        'keep({face: true});', ';'],
    ['the prompt opens by itself for a PIN', /not ok \d+ - after a PIN, waking the screen does not open the prompt/, 'extension.js',
        ' || !startsWithFace()', ''],
    ['each prompt tells tessd on its own', /not ok \d+ - P7: a new try from a closed prompt does not overtake/, 'extension.js',
        'const tell = action => (shield._tessMessages = shield._tessMessages.then(action).catch(logError));', 'const tell = action => action();'],
    ['tessd hears of the new try after the typing', /not ok \d+ - P7: typing after face was chosen again reaches tessd last/, 'extension.js',
        'this._tessLook === look && this._userVerifier ? ask', 'true ? ask', 'tell(async () => {', 'Promise.resolve().then(async () => {'],
    ['face starts although someone typed', /P7: someone types, and tessd does not know/, 'extension.js',
        'this.tessWays?.touched === false', 'this.tessWays?.typed === false'],
    ['the mouse opens a screen locked on purpose', /P15: face started/, 'extension.js',
        'this._tessByItself = byTimer && !this._isLocked;', 'this._tessByItself = true;'],
    ['an open prompt goes on after the sleep', /P15: face started/, 'extension.js',
        '} else if (verifier) {', '} else if (false) {'],
    ['the ring turns without a camera', /ring: it is on, but the camera is off/, 'extension.js',
        '    // GDM could not start it.\n    if (', '    if (false && '],
    ['the ring stops too late', /ring: it is on, and the extension is not looking/, 'extension.js',
        "this.tessWays?.looking(false);\n                tell", 'tell'],
    ['a timer outlives the prompt', /timer: one of 1800 ms is left/, 'extension.js',
        "override('clear', clear => function () {\n            if (this._tessPause)", "override('clear', clear => function () {\n            if (false)"],
    ['an old answer changes an open prompt', /exception: TypeError/, 'extension.js',
        'if (!this._dialog?._authPrompt?.tessWays)', 'if (true)'],
    ['what the camera says flies off while GNOME places things', /not ok \d+ - what the camera says stays on the field/, 'ways.js',
        'return (box.y1 + box.y2) / 2;', 'return actor.y + (box.y2 - box.y1) / 2;'],
    ['the field moves away from what the camera says', /not ok \d+ - what the camera says stays on the field/, 'ways.js',
        "prompt._mainBox.connectObject('notify::allocation', () => this._place(), this._note);", ''],
    ['the note goes on about what is over', /not ok \d+ - a PIN that turns face on again/, 'ways.js',
        'known = {...known, face_note: null};', ''],
    ['the note outlives what tessd said', /not ok \d+ - the note goes when tessd says/, 'ways.js',
        "['', this._why].includes(this._note.text)", "this._note.text === ''"],
    ['the camera looks behind the PIN field', /not ok \d+ - a PIN that turns face on again/, 'ways.js',
        "else if (this._looking && !this.touched && this._way !== 'face' && this._can('face'))", 'else if (false)'],
    ['the PIN goes out twice', /P12: 12 was sent by itself, but the question has its answer/, 'extension.js',
        ' && !this._preemptiveAnswer', ''],
];

const execute = promisify(execFile);
const base = path.join(ROOT, 'target/mutant');

async function isCaught([name, reason, file, ...changes], number) {
    const dir = path.join(base, String(number), path.basename(EXTENSION));
    fs.cpSync(EXTENSION, dir, {recursive: true});
    let text = fs.readFileSync(path.join(dir, file), 'utf8');
    for (let i = 0; i < changes.length; i += 2) {
        if (text.split(changes[i]).length !== 2)
            throw new Error(`"${name}" does not fit the code any more`);
        text = text.replace(changes[i], () => changes[i + 1]);
    }
    fs.writeFileSync(path.join(dir, file), text);
    // One that is not even JavaScript shows nothing.
    if (spawnSync(process.execPath, ['--input-type=module', '--check'], {input: text}).status !== 0)
        throw new Error(`"${name}" is not JavaScript`);
    const test = path.join(import.meta.dirname, 'lockscreen.test.js');
    const {code = 0, stdout} = await execute(process.execPath, ['--test', '--test-reporter=tap', test],
        {env: {...process.env, TESS_EXTENSION: dir}, encoding: 'utf8', maxBuffer: 2 ** 27}).catch(failure => failure);
    const caught = code !== 0 && reason.test(stdout);
    console.log(`${caught ? 'caught' : 'MISSED'}: ${name}`);
    if (!caught && process.env.VERBOSE)
        console.log(stdout.slice(0, 6000));
    return caught;
}

fs.rmSync(base, {recursive: true, force: true});
const waiting = [...MUTANTS.entries()];
let caught = 0;
// Each has a directory of its own, so they can run side by side.
await Promise.all(Array.from({length: Number(process.env.WORKERS) || availableParallelism()}, async () => {
    for (let next; (next = waiting.shift());) {
        const [number, mutant] = next;
        if (await isCaught(mutant, number))
            caught++;
    }
}));
fs.rmSync(base, {recursive: true, force: true});
console.log(`${caught} of ${MUTANTS.length} mutants caught`);
process.exitCode = caught === MUTANTS.length ? 0 : 1;
