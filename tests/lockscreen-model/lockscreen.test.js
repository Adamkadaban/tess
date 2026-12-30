// The lock screen extension in GNOME's own prompt. Run with `node --test`, see README.md. room.js explains the events.

import assert from 'node:assert/strict';
import test from 'node:test';

import {explore, run} from './explore.js';
import {AuthPromptStatus, LAST, SERVICE, STATUS} from './room.js';
import {world} from './gi.js';
import {extensionModule} from './loader.js';

async function after(events, config = {}) {
    const room = await run(config, events.trim().split(/\s+/));
    return {
        room,
        notes: room.notes,
        text: room.prompt?._entry.text,
        way: room.ways?._way,
        checking: room.prompt?.verificationStatus === AuthPromptStatus.VERIFICATION_IN_PROGRESS,
        camera: !!room.face,
        asked: world.requests.map(r => r.op),
        note: room.ways?._note.text,
    };
}

const holds = (name, events, config, more) => test(name, async () => {
    const result = await after(events, config);
    try {
        assert.deepEqual(result.notes, []);
        await more?.(result);
    } finally {
        await result.room.close();
    }
});

// Most of these are the shortest sequences that broke something in 0.6.0.

holds('P12: a PIN typed before PAM asks waits for the question', 'space paste ways:200', {}, ({checking, text}) => {
    assert.equal(checking, false);
    assert.equal(text, '12');
});
holds('P12: and is not the answer to a code', 'space paste ways:200 open ask:code', {},
    ({checking}) => assert.equal(checking, false));
holds('P12: nor to a password that tess does not ask for', 'space open ask:password paste ways:200', {asks: ['password']},
    ({checking}) => assert.equal(checking, false));
holds('P12: nor to the next question after a wrong PIN', 'space open ask:own paste ways:200 refuse paste ways:200 ask:code');
holds('P12: typing again starts the grace period anew', 'space open ask:own 1 1 back 1 ways:200', {},
    ({room}) => assert.equal(room.password.answered, true));
holds('P12: but is sent when tess asks', 'space paste ways:200 open ask:own ways:200', {},
    ({room, checking}) => {
        assert.equal(checking, true);
        assert.equal(room.password.answered, true);
    });
holds('P7: face does not start after someone typed, even if they deleted it', '1 back open', {},
    ({camera}) => assert.equal(camera, false));
holds('P7: typing after face was chosen again reaches tessd last',
    'space open 1 face 1 face_cancel:0:ok', {}, async ({room}) => {
        // The worst order in which tessd can take them.
        for (let next; (next = ['face_cancel:0:ok', 'face_resume:0:ok'].find(e => room.enabled().includes(e)));)
            await room.apply(next);
        assert.deepEqual(room.notes, []);
        assert.equal(room.typing.tessd, true);
    });
holds('P7: a new try from a closed prompt does not overtake what is typed in the next one',
    '1 open face esc gnome:300 space open 1', {}, async ({room}) => {
        for (let next; (next = ['face_cancel:0:ok', 'face_resume:0:ok'].find(e => room.enabled().includes(e)));)
            await room.apply(next);
        assert.deepEqual(room.notes, []);
        assert.equal(room.typing.tessd, true);
    });
for (const pick of ['pin', 'password', 'right', 'tab tab enter']) {
    holds(`P7: choosing PIN or password stops face, with "${pick}"`,
        `space open face:looks ${pick} face_cancel:0:ok`, {}, ({room, way}) => {
            assert.notEqual(way, 'face');
            assert.equal(room.face.cancelled, true);
        });
}
holds('P7: also before face has started', 'space pin open', {}, ({camera}) => assert.equal(camera, false));
holds('choosing face again looks again', 'space open face:looks pin face face_cancel:0:ok', {},
    ({room, asked}) => {
        assert.ok(asked.includes('face_resume'));
        assert.equal(room.ways._ring.opacity, 255);
    });
holds('also before face has started', 'space pin face open', {}, ({camera}) => assert.equal(camera, true));
holds('a choice that nobody made does not stop face', 'space open face:looks status:0:noFace', {answers: ['noFace']},
    ({way, asked}) => {
        assert.equal(way, 'pin');
        assert.ok(!asked.includes('face_cancel'));
    });
holds('P13: the keyboard goes back to the field when the buttons go', 'space open ask:own tab status:0:none');
holds('P13: and when someone locks a screen that shows the prompt', 'space open ask:own lock', {session: true});
holds('P13: and when the screen goes dark behind the prompt', 'space open ask:own 1 enter idle open ask:own gnome:10000',
    {session: true});
holds('P13: what is typed can be seen after another question', 'space open ask:code refuse 1 gnome:2928 gnome:0 ask:own', {},
    ({room}) => assert.equal(room.prompt._entry.opacity, 255));
holds('an old answer of tessd does not confuse an open prompt', 'active space status:0:none 1');
holds('an answer after the prompt is gone does nothing', 'space open ask:own paste ways:200 refuse unlock status:1:noPin');
holds('the ring stops if GDM cannot start face', 'space open', {faceStarts: false},
    ({way, note}) => {
        assert.equal(way, 'face');
        assert.equal(note, "Couldn't recognize you");
    });

holds('a PIN that turns face on again also ends the note about it',
    'space open ask:own status:0:noFace 1 1 ways:200 accept lock space open', {session: true, answers: ['noFace', 'ready']},
    async ({room, note, way}) => {
        assert.equal(note, '');
        assert.equal(way, 'pin');
        await room.apply('status:1:ready');
        assert.equal(room.ways._way, 'face');
        assert.equal(room.ways._note.text, '');
        assert.deepEqual(room.notes, []);
    });
holds('the note goes when tessd says that face works again', 'space open status:0:noFace', {answers: ['noFace', 'ready']},
    async ({room, note}) => {
        assert.equal(note, 'Too many face attempts; use your PIN');
        const {remember} = await extensionModule('ways.js');
        remember(STATUS.ready);
        // Otherwise choosing face takes the note with it.
        room.ways.touched = true;
        room.ways._apply();
        assert.equal(room.ways._way, 'pin');
        assert.equal(room.ways._note.text, '');
    });
holds('but not to a way that someone chose', 'space open pin status:0:ready', {}, ({way}) => assert.equal(way, 'pin'));
holds('what the camera says stays on the field while GNOME places things again', 'space open face:looks', {},
    ({room: {prompt, ways}, way}) => {
        assert.equal(way, 'face');
        const {_mainBox: field} = prompt;
        field.top = 160;
        ways._note.top = 230;
        ways._present();
        assert.equal(ways._note.translation_y, -70);
        field.top = 180;
        field.emit('notify::allocation');
        assert.equal(ways._note.translation_y, -50);
        field.top = NaN;
        ways._present();
        assert.equal(ways._note.translation_y, 0);
        ways.choose('pin');
        assert.equal(ways._note.translation_y, 0);
    });

for (const locked of ['lock', 'lock-keys', 'sleep']) {
    holds(`P15: after "${locked}", moving the mouse does not open the prompt`, 'active', {locked},
        ({room, asked}) => {
            assert.equal(room.prompt, null);
            assert.deepEqual(asked, []);
        });
    holds(`P15: after "${locked}", a key does, and face looks`, 'space open', {locked},
        ({camera}) => assert.equal(camera, true));
}
holds('P15: nor does it after a sleep that began with an idle lock', 'sleep wake', {session: true},
    ({room}) => assert.equal(room.prompt, null));
holds('P15: tessd may answer after someone locked the screen', 'active lock status:0:ready', {session: true},
    ({room}) => assert.equal(room.prompt, null));
holds('P15: a prompt that was open before the sleep does not look by itself',
    'space open face:looks face:ends sleep wake', {session: true}, ({way, note}) => {
        assert.equal(way, 'face');
        assert.equal(note, 'Press Enter to look again');
        assert.ok(!world.timers.some(t => t.kind === 'extension'));
    });
holds('P15: but looks when asked', 'space open face:looks face:ends sleep wake enter face_cancel:0:ok face_resume:0:ok',
    {session: true}, ({camera}) => assert.equal(camera, true));
holds('waking a screen that locked itself still opens the prompt, and face looks', 'active status:0:ready open', {},
    ({camera}) => assert.equal(camera, true));
holds('but not if face cannot be used', 'active status:0:noFace', {answers: ['noFace']},
    ({room}) => assert.equal(room.prompt, null));
holds('nor for a notification', 'notification', {session: true}, ({room, asked}) => {
    assert.equal(room.prompt, null);
    assert.deepEqual(asked, []);
});
holds('locking on purpose just after the session went idle counts', 'idle lock gnome:10000 gnome:10000',
    {locked: null, session: true}, async ({room}) => {
        while (room.enabled().includes('active'))
            await room.apply('active');
        assert.equal(room.prompt, null);
    });

const WRONG = 'paste ways:200 refuse ask:own ';
holds('P18: after 3 wrong PINs, only Enter sends the next one', `space open ask:own ${WRONG.repeat(3)} paste`, {},
    async ({room, note}) => {
        assert.ok(!world.timers.some(t => t.kind === 'ways'));
        await room.apply('enter');
        assert.equal(room.password.answered, true);
        await room.apply('refuse');
        assert.equal(room.ways._note.text, 'Wrong PIN. Try again, then press Enter.');
    });
holds('P18: the third wrong PIN says so', `space open ask:own ${WRONG.repeat(3)}`, {},
    ({note}) => assert.equal(note, 'Wrong PIN. Try again, then press Enter.'));
holds('P18: and typing says it once, also after Escape',
    `space open ask:own ${WRONG.repeat(3)} esc open ask:own`, {}, async ({room}) => {
        world.spoken = [];
        for (const event of ['1', 'back', '1', '1']) {
            await room.apply(event);
            assert.equal(room.ways._note.text, 'Press Enter to unlock.');
        }
        assert.deepEqual(world.spoken, ['Press Enter to unlock.']);
        assert.deepEqual(room.notes, []);
    });
holds('P18: the second does not', `space open ask:own ${WRONG.repeat(2)}`, {},
    ({note}) => assert.equal(note, 'Wrong PIN. Try again.'));
holds('P18: a wrong password does not count', `space open ask:own ${WRONG.repeat(2)} a enter refuse ask:own back paste ways:200`
    .replace('back ', 'pin '), {}, ({checking}) => assert.equal(checking, true));
holds('P18: another prompt still knows, and the pause of the TPM is said first',
    `space open ask:own ${WRONG.repeat(3)} ${'status:0:noPin '.repeat(4)}`, {}, async ({room, note}) => {
        assert.equal(note, 'Too many wrong PINs. Use your password for now.');
        await room.apply('esc'); // GNOME only starts again, because it was checking a PIN.
        await room.apply('esc');
        while (room.prompt)
            await room._gnomeTimer();
        for (const event of ['space', 'status:0:ready', 'open', 'ask:own', 'pin', 'paste'])
            await room.apply(event);
        assert.equal(room.ways._way, 'pin');
        if (room.enabled().includes('ways:200'))
            await room.apply('ways:200');
        assert.deepEqual(room.notes, []);
        assert.equal(room.password.answered, false);
    });

// Nobody hears that the PIN was wrong. Without PAM asking twice, this is the shortest way in which that once broke P18.
const UNHEARD = 'open ask:own paste ways:200 esc ';
async function sendsNoMore({room}) {
    assert.equal(room.wrong, 3);
    if (room.enabled().includes('ways:200'))
        await room.apply('ways:200');
    assert.deepEqual(room.notes, []);
    assert.equal(room.password.answered, false);
}
holds('P18: Escape before the refusal does not hide a wrong PIN', `space ${UNHEARD.repeat(3)} open ask:own paste`, {},
    sendsNoMore);
holds('P18: nor does a prompt that was closed', `space ${UNHEARD.repeat(3)}`, {}, async ({room}) => {
    await room.apply('esc');
    while (room.prompt)
        await room._gnomeTimer();
    for (const event of ['space', 'open', 'ask:own', 'paste'])
        await room.apply(event);
    await sendsNoMore({room});
});
holds('P18: nor does another question', `space open ${'ask:own paste ways:200 '.repeat(3)} ask:own paste`, {}, sendsNoMore);
holds('P18: face clears the count when a current look unlocks',
    `space ${UNHEARD.repeat(3)} open face:looks face:wins idle`, {session: true}, async ({room}) => {
        while (!room.shield._isLocked || world.timers.length)
            await room._gnomeTimer();
        for (const event of ['space', 'open', 'ask:own', 'paste', 'ways:200'])
            await room.apply(event);
        assert.equal(room.password.answered, true);
    });
holds('P18: unlocking starts the count anew', `space open ask:own ${WRONG.repeat(3)} paste enter accept idle`,
    {session: true}, async ({room}) => {
        while (!room.shield._isLocked || world.timers.length)
            await room._gnomeTimer();
        for (const event of ['space', 'open', 'ask:own', 'paste', 'ways:200'])
            await room.apply(event);
        assert.equal(room.password.answered, true);
    });

holds('P12: an answer that GNOME kept is not sent twice', 'space paste enter open refuse ask:own ways:200');
holds('Enter, a wrong PIN and the right one after it', 'space open ask:own 1 enter refuse ask:own paste ways:200 accept');
holds('face unlocks', 'space open face:looks face:wins', {}, ({room}) => assert.equal(room.dialog, null));
holds('typing stops face', 'space open face:looks 1 face_cancel:0:ok', {},
    ({room}) => assert.equal(room.face.cancelled, true));

// Locks the screen again after an unlock, and opens the prompt.
async function next(room, ...events) {
    while (!room.shield._isLocked || world.timers.length)
        await room._gnomeTimer();
    for (const event of ['space', 'open', ...events])
        await room.apply(event);
    assert.deepEqual(room.notes, []);
    return [room.ways._way, !!room.face];
}
const kept = () => JSON.parse(world.files.get(LAST));
holds('after a PIN, the next prompt starts with it, and the camera stays off',
    'space open ask:own paste ways:200 accept idle', {session: true}, async ({room}) => {
        assert.deepEqual(kept(), {face: false, typed: 'pin'});
        assert.deepEqual(await next(room), ['pin', false]);
        await room.apply('face');
        for (const answer of ['face_cancel:0:ok', 'face_resume:0:ok']) {
            if (room.enabled().includes(answer))
                await room.apply(answer);
        }
        assert.equal(!!room.face, true);
    });
holds('after a password too', 'space open ask:own a enter accept idle', {session: true}, async ({room}) => {
    assert.deepEqual(kept(), {face: false, typed: 'password'});
    assert.deepEqual(await next(room), ['password', false]);
});
holds('but not after one that was needed because face was off', 'space open ask:own status:0:noFace paste ways:200 accept',
    {answers: ['noFace']}, () => assert.deepEqual(kept(), {face: true, typed: 'pin'}));
holds('after face, the next prompt starts with it', 'space open face face_resume:0:ok face:looks face:wins idle',
    {session: true, face: false}, async ({room}) => {
        assert.deepEqual(kept(), {face: true, typed: 'pin'});
        assert.deepEqual(await next(room), ['face', true]);
    });
holds('after a PIN, waking the screen does not open the prompt', 'active', {face: false}, ({room, asked}) => {
    assert.equal(room.prompt, null);
    assert.deepEqual(asked, []);
});
test('without a file, or with a damaged one, it starts with face', async () => {
    const {recall, startsWithFace} = await extensionModule('ways.js');
    for (const text of [null, '', '{', '7', 'null', '{"face": 0, "typed": 5}']) {
        text === null ? world.files.delete(LAST) : world.files.set(LAST, text);
        recall();
        assert.equal(startsWithFace(), true);
    }
});

test('all sequences of 2 or 3 events, from several beginnings', async () => {
    const everything = {answers: Object.keys(STATUS), asks: ['own', 'password', 'code', 'name'], info: true};
    for (const [config, start, depth] of [
        [everything, '', 2],
        [everything, 'space open ask:own face:looks', 2],
        [{}, 'space open ask:own paste', 3],
        [{}, 'space open face:looks face:ends', 2],
        [{}, 'space open face:looks 1 face', 2],
        [{}, `space open ask:own ${WRONG.repeat(3)}`, 2],
        [{session: true}, 'space open', 2],
        [{session: true}, 'space open face:looks face:ends sleep', 1],
        [{locked: 'lock'}, 'active', 2],
        [{face: false}, 'space open ask:own', 2],
        [{session: true, locked: null}, '', 3],
    ]) {
        const {found} = await explore(config, {depth, start: start.split(' ').filter(Boolean), stop: true});
        assert.deepEqual([...found.values()], []);
    }
});

for (const [answer, way] of [['noPin', 'pin'], ['ready', 'password']]) {
    holds(`after a password with tessd saying "${answer}", digits go to: ${way}`,
        `space open ask:own status:0:${answer} a enter accept idle`, {session: true}, async ({room}) => {
            while (!room.shield._isLocked || world.timers.length)
                await room._gnomeTimer();
            await room.apply('space');
            while (room.enabled().includes('status:0:ready'))
                await room.apply('status:0:ready');
            await room.apply('1');
            assert.equal(room.ways._way, way);
        });
}

holds('P7: retry a lost cancellation in the same conversation',
    'space open face:looks 1 face_cancel:0:lost face_cancel:0:ok', {lost: true},
    ({room}) => assert.equal(room.face.cancelled, true));
holds('P7/P22: lost notifications stop only face, not a submitted password',
    'space open face:looks ask:own a enter face_cancel:0:lost face_cancel:0:lost', {lost: true}, async ({room}) => {
        assert.equal(room.enabled().includes('face:wins'), false);
        assert.equal(room.password.answered, true);
        await room.apply('accept');
        assert.equal(room.dialog, null);
    });
holds('P7: the first digit closes the control before any notification arrives',
    'space open face:looks 1', {}, ({room, text}) => {
        assert.equal(text, '1');
        assert.equal(room.enabled().includes('face:wins'), false);
    });
holds('retiring an open prompt cancels its pending retry',
    'space open face:looks face:ends disable', {rebase: true},
    ({room}) => assert.equal(room.face, null));
holds('reloading the extension retires the old face conversation',
    'space open face:looks ask:own rebase face_cancel:0:lost face_cancel:0:lost', {rebase: true, lost: true},
    async ({room}) => {
        assert.equal(room.enabled().includes('face:wins'), false);
        for (const event of ['face:ends', 'a', 'enter', 'accept'])
            await room.apply(event);
        assert.equal(room.dialog, null);
    });
for (const event of ['a', 'disable', 'rebase']) {
    holds(`P7/P22: "${event}" retires a control whose reply has not arrived`,
        `space open ask:own face_control:0:admit ${event} face_control:0:ok`, {delayControl: true, rebase: true}, ({room}) => {
            assert.equal(room.liveControl, false);
            assert.equal(room.face, null);
            assert.ok(room.password.question);
        });
}
holds('P22: password still works when no control was acknowledged',
    'space open face_control:0:lost ask:own a enter accept', {delayControl: true, lost: true},
    ({room}) => assert.equal(room.dialog, null));
holds('P22: reloading does not discard a submitted password when cancel messages go missing',
    'space open face:looks ask:own a enter rebase face_cancel:0:lost face_cancel:0:lost accept',
    {rebase: true, lost: true}, ({room}) => assert.equal(room.dialog, null));
holds('P7/P22: typing before connect does not open a control for the old request',
    'space open ask:own a connect enter', {delayConnect: true}, ({room, asked}) => {
        assert.equal(room.password.answered, true);
        assert.ok(!asked.includes('face_control'));
        assert.equal(room.face, null);
    });
holds('P7: a late control reply cannot replace the next look',
    'space open face_control:0:admit a face face_cancel:0:ok face_resume:0:ok face_control:1:ok face_control:0:ok face:looks',
    {delayControl: true}, ({room}) => assert.ok(room.faceCanWin));
holds('P13/P22: locking again after disable keeps the open password field usable',
    'space open face:looks disable ask:own lock a enter accept', {session: true, rebase: true},
    ({room}) => assert.equal(room.dialog, null));
