// Runs every sequence of events, shortest first. Sequences that lead to the same state are continued only once, unless
// `merge` is off.

import {createHash} from 'node:crypto';

import {Room} from './room.js';

const digest = text => createHash('md5').update(text).digest('base64');

export async function run(config, events) {
    const room = await new Room(config).open();
    for (const event of events) {
        const next = room.enabled();
        if (!next.includes(event)) {
            await room.close();
            throw new Error(`"${event}" cannot happen here. Possible: ${next.join(', ')}`);
        }
        await room.apply(event);
    }
    return room;
}

export async function explore(config, {
    depth, seconds = Infinity, merge = true, seen = new Set(), start = [], stop = false, allow = () => true,
}) {
    const until = performance.now() + seconds * 1000;
    const found = new Map();
    const room = await run(config, start);
    const possible = at => at.enabled().filter(event => allow(event, at));
    let level = [{events: start, next: possible(room), digest: digest(room.state())}];
    seen.add(level[0].digest);
    await room.close();
    let sequences = 0;
    for (let length = 1; length <= depth; length++) {
        const deeper = [];
        for (const {events, next, digest: from} of level) {
            let after = null;
            if (performance.now() > until)
                return {length: length - 1, sequences, states: seen.size, found, complete: false};
            for (const event of next) {
                if (!after) {
                    after = await new Room(config).open();
                    for (const e of events)
                        await after.apply(e);
                }
                await after.apply(event);
                sequences++;
                for (const note of new Set(after.notes)) {
                    const [head] = note.split('\n');
                    const kind = head.replace(/^(P12: )\d+/, '$1text');
                    if (!found.has(kind))
                        found.set(kind, {events: [...events, event], note});
                }
                if (after.notes.length === 0) {
                    const state = digest(after.state());
                    if (!merge || !seen.has(state))
                        deeper.push({events: [...events, event], next: possible(after), digest: state});
                    seen.add(state);
                    // Nothing happened, so the next event can follow right here.
                    if (merge && state === from)
                        continue;
                }
                await after.close();
                after = null;
            }
            await after?.close();
        }
        if (process.env.VERBOSE)
            console.error(`${length}: ${sequences} sequences, ${deeper.length} new states`);
        if (stop && found.size)
            return {length, sequences, states: seen.size, found, complete: false};
        level = deeper;
        if (!level.length)
            return {length: Infinity, sequences, states: seen.size, found, complete: true};
    }
    return {length: depth, sequences, states: seen.size, found, complete: false};
}

// Long random sequences, which also reach what lies deeper. A bad one is made shorter before it is reported.
export async function walk(config, {length, seconds, seed = 1}) {
    const random = () => ((seed = seed * 48271 % 0x7fffffff) - 1) / 0x7ffffffe;
    const until = performance.now() + seconds * 1000;
    const found = new Map();
    let count = 0;
    while (performance.now() < until) {
        const room = await new Room(config).open();
        const events = [];
        while (events.length < length && !room.notes.length) {
            const next = room.enabled();
            if (!next.length)
                break;
            events.push(next[Math.floor(random() * next.length)]);
            await room.apply(events.at(-1));
            count++;
        }
        const kind = room.notes[0]?.split(' ')[0];
        await room.close();
        if (kind && !found.has(kind))
            found.set(kind, await shorten(config, events, kind));
    }
    return {events: count, found};
}

async function shorten(config, events, kind) {
    const bad = async list => {
        const room = await new Room(config).open();
        for (const event of list) {
            if (room.notes.length || !room.enabled().includes(event))
                break;
            await room.apply(event);
        }
        const note = room.notes.find(n => n.startsWith(kind));
        await room.close();
        return note;
    };
    for (let at = 0; at < events.length;) {
        const without = events.toSpliced(at, 1);
        if (await bad(without)) {
            events = without;
            at = 0;
        } else {
            at++;
        }
    }
    return {events, note: await bad(events)};
}
