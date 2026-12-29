// node check.js PART...   Explores one or more of the parts below, and fails if anything is wrong. verify/lockscreen.sh
// runs them all. Writes the steps of the prompt to target/lockscreen/PART.json, for verify/lockscreen.py.

import fs from 'node:fs';
import path from 'node:path';

import {explore, walk} from './explore.js';
import {ROOT} from './loader.js';
import {STATUS, record} from './room.js';

const everything = {answers: Object.keys(STATUS), asks: ['own', 'password', 'code', 'name'], info: true};

const PARTS = {
    // From the locked screen on.
    prompt: () => explore({}, {depth: 6}),
    // From an open prompt on, where PAM has asked for the PIN and face is looking.
    asked: () => explore({asks: ['own', 'password', 'code']},
        {start: ['space', 'open', 'ask:own', 'face:looks'], depth: 5}),
    // Everything tessd and PAM may say, to someone who types a password and whose tessd was not there before.
    answers: () => explore({...everything, known: 'none', usual: 'password'}, {depth: 5}),
    // Someone who used the PIN last.
    'pin-last': () => explore({face: false}, {depth: 6}),
    // Locking on purpose, by itself and by going to sleep, waking up, and notifications.
    shield: () => explore({locked: null, session: true, asks: ['own'], answers: ['ready', 'none']}, {depth: 6}),
    // After two wrong PINs.
    'wrong-pins': () => explore({}, {
        start: ['space', 'open', 'ask:own', ...Array(2).fill(['paste', 'ways:200', 'refuse', 'ask:own']).flat()], depth: 4,
    }),
    // PINs that nobody hears about, because the prompt is closed or starts again before PAM has answered. Few events, but
    // long enough for four PINs.
    'unheard-pins': () => explore({answers: ['ready']}, {
        depth: 21,
        allow: (event, {password}) => /^(space|open|paste|ways:200|esc|refuse)$/.test(event) ||
            event === 'ask:own' && !password.question && !password.answered,
    }),
    // GDM cannot start the face service.
    'no-face-service': () => explore({faceStarts: false}, {depth: 5}),
    lifecycle: () => explore({rebase: true, lost: true, session: true},
        {start: ['space', 'open', 'face:looks'], depth: 3}),
    // Without merging, to see that merging hides nothing.
    plain: async () => {
        const [merged, plain] = [new Set(), new Set()];
        await explore({}, {depth: 4, seen: merged});
        const result = await explore({}, {depth: 4, seen: plain, merge: false});
        if (merged.size !== plain.size || ![...plain].every(state => merged.has(state)))
            result.found.set('merge', {events: [], note: `${merged.size} states when merged, ${plain.size} when not`});
        return result;
    },
    'long-prompt': () => walk(everything, {length: 60, seconds: 120, seed: Number(process.env.SEED ?? 1)}),
    'long-shield': () => walk({...everything, locked: null, session: true},
        {length: 60, seconds: 120, seed: Number(process.env.SEED ?? 1)}),
};

let failed = false;
for (const part of process.argv.slice(2)) {
    const steps = record(new Set());
    const since = performance.now();
    const {found, length, sequences, states, events} = await PARTS[part]();
    const seconds = Math.round((performance.now() - since) / 1000);
    console.log(events ? `${part}: ${events} random events in sequences of up to 60 (${seconds} s)`
        : `${part}: all sequences of up to ${length} events: ${sequences} run, ${states} states (${seconds} s)`);
    for (const {events: sequence, note} of found.values()) {
        failed = true;
        console.log(`  BROKEN after: ${sequence.join(' ')}\n    ${note.split('\n').slice(0, 4).join('\n    ')}`);
    }
    const dir = path.join(ROOT, 'target/lockscreen');
    fs.mkdirSync(dir, {recursive: true});
    fs.writeFileSync(path.join(dir, `${part}.json`), `[${[...steps].join(',\n')}]`);
}
process.exitCode = failed ? 1 : 0;
