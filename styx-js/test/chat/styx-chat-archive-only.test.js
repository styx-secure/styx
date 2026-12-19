import { beforeAll, expect, test, jest } from '@jest/globals';
import { readFileSync } from 'node:fs';
import { StyxChat, MemoryMessageStore } from '../../src/chat/styx-chat.js';
import { MlsEngine } from '../../src/crypto/mls/mls-engine.js';
import { isArchiveOnly, markArchiveOnly } from '../../src/crypto/mls/archive-only.js';

beforeAll(() => MlsEngine.initWasm({ wasmBytes: readFileSync(new URL('../../vendor/openmls-wasm/openmls_wasm_bg.wasm', import.meta.url)) }));
const denied = expect.objectContaining({ code: 'RECOVERY_REQUIRED' });
async function make(engine) {
  const store = new MemoryMessageStore();
  await store.append({ id: 'old', direction: 'in', contactPubkey: 'peer', text: 'archived plaintext', ts: 1 });
  const send = jest.fn(), append = jest.spyOn(store, 'append');
  const chat = new StyxChat({ engine, store, identity: { pubkey: engine.name, alias: 'Archive' },
    roster: { onChanged: () => () => {}, clearUnread: async () => {}, get: async () => null },
    transport: { send, onMessage: () => () => {} } });
  return { chat, send, append };
}

test('restored chat refuses QR, text, outer, typing and receipt before getters, RNG, output or obligation consumption', async () => {
  const live = await MlsEngine.create({ name: 'chat-archive' });
  const engine = await MlsEngine.restore({ name: live.name, stateBytes: live.serializeState(), identityPubKey: live.identityPublicKey() });
  const { chat, send, append } = await make(engine);
  const getter = jest.fn(() => { throw Error('input accessed'); });
  const input = new Proxy({}, { get: getter });
  const rng = jest.spyOn(globalThis.crypto, 'getRandomValues');
  try {
    expect(isArchiveOnly(chat)).toBe(true);
    await expect(chat.createQrInvite()).rejects.toThrow(denied);
    await expect(chat.acceptQrInvite(input)).rejects.toThrow(denied);
    await expect(chat.sendText('peer', input)).rejects.toThrow(denied);
    await expect(chat._send('peer', input)).rejects.toThrow(denied);
    await expect(chat.setTyping('peer', true)).rejects.toThrow(denied);
    await chat._sendReceipt('peer', 'old', 'read');
    await chat._sendIntro('peer');
    await chat.markRead('peer');
    expect(chat._readSent.has('old')).toBe(false);
    expect((await chat.listMessages('peer'))[0].text).toBe('archived plaintext');
    expect(send).not.toHaveBeenCalled(); expect(append).not.toHaveBeenCalled();
    expect(rng).not.toHaveBeenCalled(); expect(getter).not.toHaveBeenCalled();
  } finally { rng.mockRestore(); }
});

test('chat rechecks containment after an awaited store and before retained-ciphertext outer construction', async () => {
  const a = await MlsEngine.create({ name: 'chat-a' }), b = await MlsEngine.create({ name: 'peer' });
  a.startSession('peer', b.keyPackageBytes());
  const { chat, send } = await make(a);
  chat._store.append = async () => { markArchiveOnly(a); };
  await expect(chat.sendText('peer', 'will be revoked')).rejects.toThrow(denied);
  expect(isArchiveOnly(chat)).toBe(true);
  expect(send).not.toHaveBeenCalled();
});

test('revocation from text conversion and outer serialization is checked before the next RNG or transport effect', async () => {
  const a = await MlsEngine.create({ name: 'chat-text' }), b = await MlsEngine.create({ name: 'peer' });
  a.startSession('peer', b.keyPackageBytes());
  const { chat, send } = await make(a);
  const rng = jest.spyOn(globalThis.crypto, 'getRandomValues');
  try {
    await expect(chat.sendText('peer', { toString() { markArchiveOnly(a); return 'revoked'; } })).rejects.toThrow(denied);
    expect(rng).not.toHaveBeenCalled(); expect(send).not.toHaveBeenCalled();
  } finally { rng.mockRestore(); }
  const live = await MlsEngine.create({ name: 'chat-outer' });
  const outer = await make(live);
  await expect(outer.chat._send('peer', { toJSON() { markArchiveOnly(live); return { ct: 'retained ciphertext' }; } })).rejects.toThrow(denied);
  expect(outer.send).not.toHaveBeenCalled();
});

// ---- Continuations: an oracle ledger over a real live pair ----------------------------------------
// Every boundary the chat crosses is a probe that notes the start and the end of the call together
// with the containment sample of the chat at that instant: backend writes, store, roster, transport,
// events, session.encrypt, the welcome MAC and the JSON primitives. A seam armed by the test revokes
// the engine at an exact point, so an effect that began before the latch (and may end after it) is
// told apart from one that began after it. Reads of the archive and of a port property are noted as
// `read:` and are not part of the safety set.
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const unb64 = (text) => new Uint8Array(Buffer.from(text, 'base64'));
const utf8 = (value) => new TextEncoder().encode(value);
let rigs = 0;

async function rig({ paired = true, contact = false } = {}) {
  rigs += 1;
  const a = await MlsEngine.create({ name: `chat-live-${rigs}` }), b = await MlsEngine.create({ name: 'peer' });
  let chat, session = null, observing = false, seq = 0, latchSeq = null, latched = null, atLatch = null;
  const entries = [], armed = new Set(), reached = [], sent = [], events = [], readSentWrites = [];
  const kv = new Map(), contacts = new Set(contact ? ['peer'] : []);
  const parse = JSON.parse, stringify = JSON.stringify;
  const sample = () => isArchiveOnly(chat);
  const state = () => stringify({
    seen: [...chat._seenIncoming], pending: [...chat._pending.entries()], groups: { ...chat._groups }, readSent: [...chat._readSent],
  });
  // The revocation of an armed seam: the latch position, the sample and the state snapshot are taken at once.
  const revoke = () => {
    markArchiveOnly(a);
    seq += 1; latchSeq = seq; latched = sample(); atLatch = state();
  };
  const reach = (seam, deferred = false) => {
    if (!observing || !armed.delete(seam)) return;
    reached.push(seam);
    if (deferred) queueMicrotask(revoke); else revoke();
  };
  const begin = (effect) => {
    seq += 1;
    const entry = { effect, start: seq, startedContained: sample(), endedContained: null };
    entries.push(entry);
    return entry;
  };
  const end = (entry) => { seq += 1; entry.endedContained = sample(); };
  // One observed call. The armed seam `name` revokes while the call is in flight; `name:settled`
  // revokes in a microtask queued right after its promise resolved, that is after the continuation
  // of the function awaiting it and before the continuation of that function's own caller.
  const effect = (name, run) => {
    if (!observing) return run();
    const entry = begin(name);
    let running;
    try { running = run(); } catch (error) { end(entry); throw error; }
    reach(name);
    if (running === null || typeof running !== 'object' || typeof running.then !== 'function') { end(entry); return running; }
    return new Promise((resolve, reject) => {
      running.then((value) => { end(entry); resolve(value); reach(`${name}:settled`, true); },
        (error) => { end(entry); reject(error); });
    });
  };
  const known = (pubkey) => { if (!contacts.has(pubkey)) throw new Error(`Unknown contact: ${pubkey}`); };
  const backend = {
    get: async (key) => (kv.has(key) ? kv.get(key) : null),
    set: (key, value) => effect(`set:${key}`, async () => {
      kv.set(key, value);
      if (key === 'read-sent') readSentWrites.push([...value]);
    }),
    delete: (key) => effect(`delete:${key}`, async () => { kv.delete(key); }),
  };
  const store = new MemoryMessageStore();
  const append = store.append.bind(store), list = store.list.bind(store);
  store.append = (msg) => effect('append', () => append(msg));
  store.list = (pubkey, opts) => effect('read:store.list', () => list(pubkey, opts));
  const roster = {
    onChanged: () => () => {},
    get: (pubkey) => effect('read:roster.get', async () => (contacts.has(pubkey) ? { pubkey, alias: 'Peer' } : null)),
    touch: (pubkey) => effect('roster.touch', async () => { known(pubkey); }),
    clearUnread: (pubkey) => effect('roster.clearUnread', async () => { known(pubkey); }),
    setPeerAlias: (pubkey) => effect('roster.setPeerAlias', async () => { known(pubkey); }),
  };
  const deliver = (to, bytes) => {
    sent.push({ to, bytes, startedContained: sample() });
    return effect('send', async () => undefined);
  };
  const transport = { onMessage: () => () => {}, get send() { return effect('read:transport.send', () => deliver); } };
  chat = new StyxChat({ engine: a, store, roster, transport, identity: { pubkey: a.name, alias: 'Live' } });
  chat._backend = backend;
  chat.onMessage((msg) => effect('event:message', () => { events.push(['message', msg.id]); }));
  chat.onMessageState((id, value) => effect('event:state', () => { events.push(['state', id, value]); }));
  chat.onPairing((info) => effect('event:pairing', () => { events.push(['pairing', info.pubkey]); }));
  chat.onInviteRejected((info) => effect('event:invite-rejected', () => { events.push(['invite-rejected', info.from]); }));
  const mac = chat._welcomeMac.bind(chat);
  chat._welcomeMac = (...args) => effect('mac', () => mac(...args));
  if (paired) {
    const started = a.startSession('peer', b.keyPackageBytes(), { expectedPeer: 'peer' });
    session = b.joinSession(a.name, started.welcome, started.ratchetTree, { expectedPeer: a.name, groupId: started.groupId });
    chat._groups.peer = started.groupId;
    const own = a.session('peer'), encrypt = own.encrypt.bind(own);
    own.encrypt = (plaintext) => effect('encrypt', () => encrypt(plaintext));
  }
  JSON.parse = (...args) => effect('parse', () => parse(...args));
  JSON.stringify = (...args) => effect('serialize', () => stringify(...args));
  const count = (select) => {
    const totals = {};
    for (const entry of entries) if (select(entry)) totals[entry.effect] = (totals[entry.effect] ?? 0) + 1;
    return totals;
  };
  return {
    a, b, chat, kv, sent, events, readSentWrites,
    /** Arm a seam: the engine is revoked when it is reached (once). */
    arm: (seam) => { armed.add(seam); },
    start: () => { observing = true; },
    stop: () => { observing = false; },
    close: () => { observing = false; JSON.parse = parse; JSON.stringify = stringify; },
    /** Put a message into the history without going through the probes. */
    seed: (msg) => append(msg),
    /** An application frame from the peer, as the transport would deliver it. */
    fromPeer: (payload) => utf8(stringify({ t: 'app', ct: b64(session.encrypt(utf8(stringify(payload)))) })),
    /** What the peer reads in an application frame the chat sent. */
    opened: (frame) => parse(new TextDecoder().decode(session.decrypt(unb64(parse(new TextDecoder().decode(frame.bytes)).ct)).plaintext)),
    /** The chat shows a QR; the peer answers with a Welcome built on its KeyPackage (the frame `from` will carry). */
    welcome: async (from) => {
      const { qr } = await chat.createQrInvite();
      const invite = parse(new TextDecoder().decode(unb64(qr.replace('styx://invite/', ''))));
      const started = b.startSession(a.name, unb64(invite.kp), { expectedPeer: a.name });
      session = started.session;
      return utf8(stringify({
        t: 'welcome', from: { pubkey: from }, welcome: b64(started.welcome), tree: b64(started.ratchetTree), groupId: started.groupId,
        hmac: b64(mac(unb64(invite.nonce), started.welcome, started.ratchetTree, started.groupId)),
      }));
    },
    /** A QR shown by the peer, for the chat to scan. */
    invite: () => `styx://invite/${b64(utf8(stringify({
      pubkey: 'peer', alias: 'Peer', kp: b64(b.keyPackageBytes()), nonce: b64(new Uint8Array(32).fill(7)),
    })))}`,
    startedBefore: () => count((entry) => !entry.startedContained),
    completedAfter: () => count((entry) => !entry.startedContained && entry.endedContained === true),
    startedAfter: () => count((entry) => entry.startedContained && !entry.effect.startsWith('read:')),
    reached: () => reached.slice(),
    latched: () => latched,
    sinceLatch: () => { if (atLatch === null) return 'no latch'; return state() === atLatch ? 'unchanged' : 'changed'; },
    /** Every sample agrees with the position of the latch: nothing else contained the chat. */
    coherent: () => entries.every((entry) => entry.startedContained === (latchSeq !== null && entry.start > latchSeq)),
  };
}

const settled = (call) => (call.status === 'rejected' ? (call.reason?.code ?? `rejected: ${call.reason}`) : 'fulfilled');
const stopped = (carried, seam) => ({
  safety: {}, outcome: { handler: 'fulfilled', state: 'unchanged' }, witness: { latched: true, carried, reached: [seam], coherent: true },
});

test('_persistMls reports containment that lands on its last write', async () => {
  const persist = async (seam) => {
    const r = await rig();
    try {
      if (seam) r.arm(seam);
      r.start();
      const [call] = await Promise.allSettled([r.chat._persistMls()]);
      return { r, call };
    } finally { r.close(); }
  };
  // Control: without revocation both writes are made and the call resolves.
  const live = await persist(null);
  expect(settled(live.call)).toBe('fulfilled');
  expect(live.r.startedBefore()).toEqual({ 'set:mls:state': 1, 'set:mls:groups': 1 });
  expect(live.r.startedAfter()).toEqual({});

  const revoked = await persist('set:mls:groups');
  expect({
    safety: revoked.r.startedAfter(),
    outcome: settled(revoked.call),
    witness: { latched: revoked.r.latched(), carried: revoked.r.completedAfter(), coherent: revoked.r.coherent() },
  }).toEqual({
    safety: {}, outcome: 'RECOVERY_REQUIRED', witness: { latched: true, carried: { 'set:mls:groups': 1 }, coherent: true },
  });
});

test('inbound application stops silently when containment lands at any await: nothing decrypted is parsed, marked seen, stored, surfaced or acknowledged', async () => {
  const inbound = async (payload, seam, contact) => {
    const r = await rig({ contact });
    try {
      const bytes = r.fromPeer(payload);
      if (seam) r.arm(seam);
      r.start();
      const [handler] = await Promise.allSettled([r.chat._onWire('peer', bytes)]);
      return { r, row: {
        safety: r.startedAfter(),
        outcome: { handler: settled(handler), state: r.sinceLatch() },
        witness: { latched: r.latched(), carried: r.completedAfter(), reached: r.reached(), coherent: r.coherent() },
      } };
    } finally { r.close(); }
  };
  const msg = { t: 'msg', id: 'm-in', text: 'hello', ts: 1700000000000 };
  const intro = { t: 'intro', alias: 'Peer name' };
  const receipt = { t: 'receipt', ref: 'm-out', kind: 'read' };

  // Controls without revocation: each kind of payload is processed, and every probe sees it.
  const liveMsg = await inbound(msg, null, true);
  expect(liveMsg.row.outcome.handler).toBe('fulfilled');
  expect(liveMsg.r.startedBefore()).toEqual({
    parse: 2, 'set:mls:state': 2, 'set:mls:groups': 2, append: 1, 'set:msgs': 1, 'roster.touch': 1, 'event:message': 1,
    serialize: 2, encrypt: 1, 'read:transport.send': 1, send: 1,
  });
  expect(liveMsg.r.startedAfter()).toEqual({});
  expect((await liveMsg.r.chat.listMessages('peer')).map((stored) => stored.id)).toEqual(['m-in']);
  expect(liveMsg.r.events).toEqual([['message', 'm-in']]);
  expect(liveMsg.r.sent.map((frame) => liveMsg.r.opened(frame))).toEqual([{ t: 'receipt', ref: 'm-in', kind: 'delivered' }]);
  const liveIntro = await inbound(intro, null, false);
  expect(liveIntro.row.outcome.handler).toBe('fulfilled');
  expect([...liveIntro.r.chat._pending.entries()]).toEqual([['peer', { pubkey: 'peer', alias: 'Peer name', peerAlias: 'Peer name' }]]);
  expect(liveIntro.r.startedAfter()).toEqual({});
  const liveReceipt = await inbound(receipt, null, true);
  expect(liveReceipt.row.outcome.handler).toBe('fulfilled');
  expect(liveReceipt.r.events).toEqual([['state', 'm-out', 'read']]);
  expect(liveReceipt.r.startedAfter()).toEqual({});

  // Nine revocations. Safety (INV-6): no parsing, store, backend, roster write, event, send or encrypt
  // starts once the chat is contained. Outcome: the handler resolves and the state is the one at the
  // latch. Witness: the armed effect began before the latch and ended after it.
  const observed = {
    'msg: set mls:state': (await inbound(msg, 'set:mls:state', true)).row,
    'msg: set mls:groups': (await inbound(msg, 'set:mls:groups', true)).row,
    'msg: microtask after persistence': (await inbound(msg, 'set:mls:groups:settled', true)).row,
    'msg: store.append': (await inbound(msg, 'append', true)).row,
    'msg: set msgs': (await inbound(msg, 'set:msgs', true)).row,
    'msg: roster.touch': (await inbound(msg, 'roster.touch', true)).row,
    'intro: set mls:groups': (await inbound(intro, 'set:mls:groups', false)).row,
    'intro: roster.get': (await inbound(intro, 'read:roster.get', false)).row,
    'receipt: set mls:groups': (await inbound(receipt, 'set:mls:groups', true)).row,
  };
  expect(observed).toEqual({
    'msg: set mls:state': stopped({ 'set:mls:state': 1 }, 'set:mls:state'),
    'msg: set mls:groups': stopped({ 'set:mls:groups': 1 }, 'set:mls:groups'),
    'msg: microtask after persistence': stopped({}, 'set:mls:groups:settled'),
    'msg: store.append': stopped({ append: 1 }, 'append'),
    'msg: set msgs': stopped({ 'set:msgs': 1 }, 'set:msgs'),
    'msg: roster.touch': stopped({ 'roster.touch': 1 }, 'roster.touch'),
    'intro: set mls:groups': stopped({ 'set:mls:groups': 1 }, 'set:mls:groups'),
    'intro: roster.get': stopped({ 'read:roster.get': 1 }, 'read:roster.get'),
    'receipt: set mls:groups': stopped({ 'set:mls:groups': 1 }, 'set:mls:groups'),
  });
});

test('welcome continuation stops silently when containment lands during invite retirement, MLS persistence or roster lookup', async () => {
  const welcome = async (from, seam) => {
    const r = await rig({ paired: false });
    try {
      const bytes = await r.welcome(from);
      if (seam) r.arm(seam);
      r.start();
      const [handler] = await Promise.allSettled([r.chat._onWire(from, bytes)]);
      return { r, row: {
        safety: r.startedAfter(),
        outcome: { handler: settled(handler), state: r.sinceLatch() },
        witness: { latched: r.latched(), carried: r.completedAfter(), reached: r.reached(), coherent: r.coherent() },
      } };
    } finally { r.close(); }
  };

  // Controls without revocation: an accepted Welcome becomes a pending pairing with an intro sent
  // back; a Welcome whose group belongs to another credential is refused and reported.
  const accepted = await welcome('peer', null);
  expect(accepted.row.outcome.handler).toBe('fulfilled');
  expect(accepted.r.events).toEqual([['pairing', 'peer']]);
  expect([...accepted.r.chat._pending.keys()]).toEqual(['peer']);
  expect(typeof accepted.r.chat._groups.peer).toBe('string');
  expect(accepted.r.sent.map((frame) => accepted.r.opened(frame))).toEqual([{ t: 'intro', alias: 'Live' }]);
  expect(accepted.r.startedAfter()).toEqual({});
  const refused = await welcome('mallory', null);
  expect(refused.row.outcome.handler).toBe('fulfilled');
  expect(refused.r.events).toEqual([['invite-rejected', 'mallory']]);
  expect({ pending: refused.r.chat._pending.size, groups: Object.keys(refused.r.chat._groups), sent: refused.r.sent.length })
    .toEqual({ pending: 0, groups: [], sent: 0 });
  expect(refused.r.startedAfter()).toEqual({});

  const observed = {
    'W1: invite retirement, refused binding': (await welcome('mallory', 'delete:invite:nonce')).row,
    'W2: invite retirement, accepted': (await welcome('peer', 'delete:invite:nonce')).row,
    'set mls:groups': (await welcome('peer', 'set:mls:groups')).row,
    'roster.get': (await welcome('peer', 'read:roster.get')).row,
  };
  expect(observed).toEqual({
    'W1: invite retirement, refused binding': stopped({ 'delete:invite:nonce': 1 }, 'delete:invite:nonce'),
    'W2: invite retirement, accepted': stopped({ 'delete:invite:nonce': 1 }, 'delete:invite:nonce'),
    'set mls:groups': stopped({ 'set:mls:groups': 1 }, 'set:mls:groups'),
    'roster.get': stopped({ 'read:roster.get': 1 }, 'read:roster.get'),
  });
});

test('markRead never records a read receipt that containment prevented, in memory or durably', async () => {
  const read = async (seam) => {
    const r = await rig({ contact: true });
    try {
      for (const id of ['m1', 'm2', 'm3']) await r.seed({ id, direction: 'in', contactPubkey: 'peer', text: id, ts: 1 });
      if (seam) r.arm(seam);
      r.start();
      const [call] = await Promise.allSettled([r.chat.markRead('peer')]);
      r.close();
      // The receipts the peer can read, among the frames whose send began before the latch.
      const emitted = r.sent.filter((frame) => !frame.startedContained).map((frame) => r.opened(frame).ref);
      const recorded = [...new Set([...r.chat._readSent, ...r.readSentWrites.flat()])];
      return {
        safety: r.startedAfter(),
        outcome: { call: settled(call), readSent: [...r.chat._readSent], durable: r.kv.get('read-sent') ?? null, emitted },
        // INV-7: whatever is recorded, in memory or in any durable write, was emitted before the latch.
        recordedWithoutEmission: recorded.filter((id) => !emitted.includes(id)),
        witness: { latched: r.latched(), carried: r.completedAfter(), coherent: r.coherent() },
      };
    } finally { r.close(); }
  };
  const all = ['m1', 'm2', 'm3'];
  const row = (readSent, emitted, carried) => ({
    safety: {}, outcome: { call: 'fulfilled', readSent, durable: readSent.length ? readSent : null, emitted },
    recordedWithoutEmission: [], witness: { latched: true, carried, coherent: true },
  });

  // Control without revocation: three receipts, each recorded.
  expect(await read(null)).toEqual({ ...row(all, all, {}), witness: { latched: null, carried: {}, coherent: true } });

  const observed = {
    'roster.clearUnread': await read('roster.clearUnread'),
    'store.list': await read('read:store.list'),
    'set mls:groups of receipt 1': await read('set:mls:groups'),
    'transport.send of receipt 1': await read('send'),
    'set read-sent': await read('set:read-sent'),
  };
  expect(observed).toEqual({
    'roster.clearUnread': row([], [], { 'roster.clearUnread': 1 }),
    'store.list': row([], [], { 'read:store.list': 1 }),
    'set mls:groups of receipt 1': row([], [], { 'set:mls:groups': 1 }),
    'transport.send of receipt 1': row([], ['m1'], { send: 1 }),
    'set read-sent': row(all, all, { 'set:read-sent': 1 }),
  });
});

test('live markRead acknowledges each message once, records it after emission and deduplicates concurrent and repeated calls', async () => {
  const r = await rig({ contact: true });
  try {
    const receipts = (ids) => ids.map((ref) => ({ t: 'receipt', ref, kind: 'read' }));
    for (const [index, id] of ['m1', 'm2', 'm3'].entries()) await r.seed({ id, direction: 'in', contactPubkey: 'peer', text: id, ts: index + 1 });
    r.start();
    await r.chat.markRead('peer'); // sequential
    r.stop();
    expect(r.sent.map((frame) => r.opened(frame))).toEqual(receipts(['m1', 'm2', 'm3']));
    expect([...r.chat._readSent]).toEqual(['m1', 'm2', 'm3']);
    expect(r.kv.get('read-sent')).toEqual(['m1', 'm2', 'm3']);
    r.start();
    await r.chat.markRead('peer'); // repeated: nothing is acknowledged twice
    r.stop();
    expect(r.sent.length).toBe(3);
    for (const [index, id] of ['m4', 'm5'].entries()) await r.seed({ id, direction: 'in', contactPubkey: 'peer', text: id, ts: index + 4 });
    r.start();
    await Promise.all([r.chat.markRead('peer'), r.chat.markRead('peer')]); // concurrent: one call reserves
    r.stop();
    expect(r.sent.slice(3).map((frame) => r.opened(frame))).toEqual(receipts(['m4', 'm5']));
    expect([...r.chat._readSent]).toEqual(['m1', 'm2', 'm3', 'm4', 'm5']);
    expect(r.kv.get('read-sent')).toEqual(['m1', 'm2', 'm3', 'm4', 'm5']);
    // Every id recorded, in memory or in any durable write, has its receipt emitted; nothing is contained.
    expect(r.readSentWrites).toEqual([['m1', 'm2', 'm3'], ['m1', 'm2', 'm3', 'm4', 'm5']]);
    expect(isArchiveOnly(r.chat)).toBe(false);
    expect(r.startedAfter()).toEqual({});
    expect(r.startedBefore()).toMatchObject({ 'roster.clearUnread': 4, encrypt: 5, send: 5, 'set:read-sent': 2 });
  } finally { r.close(); }
});

test('outbound continuations report containment instead of a failed transport state', async () => {
  const outbound = async (paired, seam, call) => {
    const r = await rig({ paired, contact: true });
    try {
      const argument = paired ? 'hello' : r.invite();
      if (seam) r.arm(seam);
      r.start();
      const [result] = await Promise.allSettled([call(r.chat, argument)]);
      r.close();
      return { r, result, row: {
        safety: r.startedAfter(),
        outcome: { call: settled(result), states: r.events.filter(([name]) => name === 'state').map(([, , value]) => value), sends: r.sent.length },
        witness: { latched: r.latched(), carried: r.completedAfter(), reached: r.reached(), coherent: r.coherent() },
      } };
    } finally { r.close(); }
  };
  const text = (seam) => outbound(true, seam, (chat, value) => chat.sendText('peer', value));
  const accept = (seam) => outbound(false, seam, (chat, qr) => chat.acceptQrInvite(qr));

  // Controls without revocation: the text is sent and reported as sent; the scanned invite is
  // answered with a Welcome carrying its MAC, then an intro.
  const liveText = await text(null);
  expect(liveText.row.outcome).toEqual({ call: 'fulfilled', states: ['sent'], sends: 1 });
  expect(liveText.result.value.state).toBe('sent');
  expect(liveText.r.opened(liveText.r.sent[0])).toMatchObject({ t: 'msg', id: liveText.result.value.id, text: 'hello' });
  expect(liveText.r.startedAfter()).toEqual({});
  const liveAccept = await accept(null);
  expect(liveAccept.row.outcome).toEqual({ call: 'fulfilled', states: [], sends: 2 });
  expect(liveAccept.result.value).toEqual({ contactPubkey: 'peer' });
  expect(liveAccept.r.startedBefore()).toMatchObject({ mac: 1, send: 2 });
  expect(liveAccept.r.startedAfter()).toEqual({});

  // Safety (INV-8): no MAC, outer serialisation, send or event starts once the chat is contained.
  // Outcome: the call rejects with RECOVERY_REQUIRED and no message is reported as failed.
  const refusedCall = (carried, seam) => ({
    safety: {}, outcome: { call: 'RECOVERY_REQUIRED', states: [], sends: 0 }, witness: { latched: true, carried, reached: [seam], coherent: true },
  });
  const observed = {
    'sendText: set mls:groups': (await text('set:mls:groups')).row,
    'sendText: transport.send getter': (await text('read:transport.send')).row,
    'acceptQrInvite: microtask after persistence': (await accept('set:mls:groups:settled')).row,
  };
  expect(observed).toEqual({
    'sendText: set mls:groups': refusedCall({ 'set:mls:groups': 1 }, 'set:mls:groups'),
    'sendText: transport.send getter': refusedCall({ 'read:transport.send': 1 }, 'read:transport.send'),
    'acceptQrInvite: microtask after persistence': refusedCall({}, 'set:mls:groups:settled'),
  });
});
