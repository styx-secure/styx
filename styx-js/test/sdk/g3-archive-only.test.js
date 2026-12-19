import { test, expect, jest, beforeAll, afterAll } from '@jest/globals';
import { WebSocket, WebSocketServer } from 'ws';
import { schnorr } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes, utf8Encode, bytesToBase64 } from '../../src/utils.js';
import { createStyxClient, SDK_INTERFACE_VERSION } from '../../src/sdk/index.js';
import { SDK_WIRE_VERSION } from '../../src/sdk/wire-version.js';
import { createOutbox } from '../../src/sdk/delivery/outbox.js';
import { createReceipts } from '../../src/sdk/delivery/receipts.js';
import { markArchiveOnly, isArchiveOnly, linkContainment } from '../../src/crypto/mls/archive-only.js';

const own = 'a'.repeat(64), peer = 'b'.repeat(64);
const pause = () => new Promise((resolve) => setTimeout(resolve, 0));
const clock = { now: () => 12000, setTimer: (cb, ms) => setTimeout(cb, ms), clearTimer: (h) => clearTimeout(h) };
const delivery = { maxAttempts: 2, deadlineMs: 30000, perRelayTimeoutMs: 11000, receiptMode: 'RELAY_ACCEPTANCE_ONLY' };
const original = globalThis.WebSocket;
beforeAll(() => { globalThis.WebSocket = WebSocket; }); afterAll(() => { globalThis.WebSocket = original; });
function ports() {
  return { storage: { list: () => [], get: () => null, put: jest.fn(() => true), update: () => true, remove: () => true },
    session: { seal: jest.fn(() => ({ ciphertext: new Uint8Array([1]) })), open: jest.fn(() => ({ plaintext: new Uint8Array([2]) })),
      createKeyPackage: jest.fn(() => new Uint8Array([3])), startSession: jest.fn(), joinSession: jest.fn() },
    identity: { getPublicKey: () => own, sign: jest.fn(() => new Uint8Array(64)), giftWrap: jest.fn(), unwrapGift: jest.fn() } };
}
async function relay() {
  const server = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  await new Promise((r) => server.once('listening', r));
  server.on('connection', (s) => s.on('message', (raw) => { const f = JSON.parse(String(raw)); if (f[0] === 'REQ') s.send(JSON.stringify(['EOSE', f[1]])); }));
  return { url: 'ws' + '://' + '127.0.0.1:' + server.address().port,
    close: async () => { for (const s of server.clients) s.terminate(); await new Promise((r) => server.close(r)); } };
}

test('managed identity revocation survives wrappers, a new SDK client and a new signer; no send/invite/outer effects or getters', async () => {
  const r = await relay();
  try {
    const p = ports(), source = {};
    linkContainment(p.session, source);
    for (let run = 0; run < 2; run += 1) {
      p.identity = { ...p.identity, sign: jest.fn(() => new Uint8Array(64)) };
      const made = createStyxClient({ interfaceVersion: SDK_INTERFACE_VERSION, relays: [r.url], ports: p, clock, delivery });
      expect(made.ok).toBe(true);
      const c = made.value;
      try {
        expect((await c.start()).ok).toBe(true);
        markArchiveOnly(source);
        // Caller claims cannot clear an identity-based managed revocation.
        p.session.archiveOnly = false; p.session.fresh = true;
        expect(isArchiveOnly(c)).toBe(true);
        const getter = jest.fn(() => { throw Error('input getter'); });
        const arg = new Proxy({}, { get: getter, ownKeys: getter });
        const rng = jest.spyOn(globalThis.crypto, 'getRandomValues');
        try {
          for (const name of ['send', 'publishKeyPackage', 'invite', 'acceptInvite']) {
            expect(await c[name](arg)).toEqual({ ok: false, code: 'E_SDK_SESSION_FAILED' });
          }
          expect(getter).not.toHaveBeenCalled(); expect(rng).not.toHaveBeenCalled();
          expect(p.session.seal).not.toHaveBeenCalled(); expect(p.session.createKeyPackage).not.toHaveBeenCalled();
          expect(p.identity.sign).not.toHaveBeenCalled(); expect(p.identity.giftWrap).not.toHaveBeenCalled();
          expect(p.storage.put).not.toHaveBeenCalled();
        } finally { rng.mockRestore(); }
      } finally { await c.shutdown(); }
    }
  } finally { await r.close(); }
}, 60000);

test('outbox independently gates before seal and rechecks after an untrusted seal before outer RNG/sign/output', async () => {
  for (const when of ['before', 'seal']) {
    const p = ports();
    if (when === 'before') markArchiveOnly(p.session);
    else p.session.seal.mockImplementation(() => { markArchiveOnly(p.session); return { ciphertext: new Uint8Array([1]) }; });
    const publish = jest.fn();
    const o = createOutbox({ ...p, clock, delivery, relayCount: 1, publish });
    const rng = jest.spyOn(globalThis.crypto, 'getRandomValues');
    try {
      expect(await o.send({ recipient: peer, plaintext: new Uint8Array([1]) })).toEqual({ ok: false, code: 'E_SDK_SESSION_FAILED' });
      expect(p.identity.sign).not.toHaveBeenCalled(); expect(publish).not.toHaveBeenCalled(); expect(rng).not.toHaveBeenCalled();
      if (when === 'before') expect(p.session.seal).not.toHaveBeenCalled();
    } finally { rng.mockRestore(); await o.shutdown(); }
  }
});

test('independent best-effort receipt and shutdown paths recheck revocation after open/delivery before RNG and signing', async () => {
  const secret = schnorr.utils.randomPrivateKey(), sender = bytesToHex(schnorr.getPublicKey(secret));
  const tags = [['p', own], ['v', SDK_WIRE_VERSION], ['n', '1'.repeat(32)], ['r', '1']];
  const unsigned = { pubkey: sender, created_at: 12, kind: 4741, tags, content: bytesToBase64(new Uint8Array([1])) };
  const id = bytesToHex(sha256(utf8Encode(JSON.stringify([0, sender, 12, 4741, tags, unsigned.content]))));
  const event = { ...unsigned, id, sig: bytesToHex(schnorr.sign(hexToBytes(id), secret)) };
  for (const shutdown of [false, true]) {
    const p = ports(), publishReceipt = jest.fn();
    let receipts;
    let delivered = false;
    const reserveMessage = () => async () => { delivered = true; markArchiveOnly(p.session); if (shutdown) receipts.shutdown(); return true; };
    receipts = createReceipts({ ...p, clock, publicKey: own, perRelayTimeoutMs: 1000, reserveMessage, publishReceipt });
    const rng = jest.spyOn(globalThis.crypto, 'getRandomValues');
    try {
      receipts.ingest({ relayIndex: 0, relay: 'local', data: ['EVENT', 'sub', event] });
      for (let n = 0; n < 30 && !delivered; n += 1) await pause();
      expect(delivered).toBe(true);
      await receipts.settled();
      expect(p.identity.sign).not.toHaveBeenCalled(); expect(publishReceipt).not.toHaveBeenCalled(); expect(rng).not.toHaveBeenCalled();
    } finally { rng.mockRestore(); receipts.shutdown(); await receipts.settled(); await receipts.drained(); }
  }
});

test('loaded pending traffic and receiptsDue stay unprocessed, including shutdown, without consuming obligations', async () => {
  const { createReceiveState, RECEIVE_SCHEMA, RECEIVE_SCOPE, readReceiveLimits } = await import('../../src/sdk/delivery/receive-state.js');
  const p = ports(), pendingId = 'c'.repeat(64), dueId = 'd'.repeat(64);
  const snapshot = { schema: RECEIVE_SCHEMA, identity: own, scope: RECEIVE_SCOPE, revision: 4, storedBytes: 100,
    cursors: [], pending: [{ eventId: pendingId, sender: peer, ciphertext: new Uint8Array([1]), receiptRequested: true }],
    ready: [], acknowledged: [dueId], receiptsDue: [{ eventId: dueId, sender: peer }], seen: [pendingId, dueId] };
  const port = { load: () => snapshot, receiptDone: jest.fn(), stage: jest.fn(), commit: jest.fn() };
  p.session.openCandidate = jest.fn();
  markArchiveOnly(port);
  const publish = jest.fn(), drain = jest.fn();
  const receive = createReceiveState({ port, session: p.session, identity: p.identity, clock: { ...clock, setTimer: () => null },
    publicKey: own, relays: ['local'], limits: readReceiveLimits(), subscriptionBase: 'g3', scan: () => ({ unknown: false, malformed: false }),
    call: async (holder, name, args) => ({ settled: 'value', value: await holder[name](...args) }), emit: () => {}, deliver: () => null });
  expect(await receive.load()).toBeNull();
  const rng = jest.spyOn(globalThis.crypto, 'getRandomValues');
  try {
    expect(await receive.recover()).toBeNull();
    receive.startRunning({ connected: () => 1, publish, drain }); receive.wake(); receive.stop();
    await receive.settled();
    expect(p.session.openCandidate).not.toHaveBeenCalled(); expect(p.identity.sign).not.toHaveBeenCalled();
    expect(port.receiptDone).not.toHaveBeenCalled(); expect(publish).not.toHaveBeenCalled(); expect(drain).not.toHaveBeenCalled();
    expect(rng).not.toHaveBeenCalled(); expect(snapshot.receiptsDue).toHaveLength(1); expect(snapshot.pending).toHaveLength(1);
  } finally { rng.mockRestore(); receive.dispose(); }
});

test('positive replay is only the exact full event retained by an in-memory live attempt, with zero new crypto', async () => {
  const p = ports(), timers = [], events = [], attempts = [];
  const fakeClock = { now: () => 12000, setTimer: (callback, ms) => { const t = { callback, ms }; timers.push(t); return t; }, clearTimer: () => {} };
  const publish = (event) => {
    events.push(JSON.stringify(event));
    const attempt = { outcomes: ['PENDING'], onOutcome: () => () => {},
      onSettled: (callback) => { attempt.finish = callback; return () => {}; }, ignoreAcks: () => {} };
    attempts.push(attempt); return attempt;
  };
  const outbox = createOutbox({ ...p, clock: fakeClock, random: { nextUint32: () => 0 }, delivery, relayCount: 1, publish });
  try {
    const sent = await outbox.send({ recipient: peer, plaintext: new Uint8Array([9]) });
    expect(sent.ok).toBe(true);
    for (let n = 0; n < 30 && attempts.length === 0; n += 1) await pause();
    expect(attempts).toHaveLength(1);
    const signatures = p.identity.sign.mock.calls.length, seals = p.session.seal.mock.calls.length;
    const rng = jest.spyOn(globalThis.crypto, 'getRandomValues');
    try {
      attempts[0].finish();
      const retry = timers.find((t) => t.ms === 500);
      expect(retry).toBeDefined(); retry.callback();
      for (let n = 0; n < 30 && attempts.length < 2; n += 1) await pause();
      expect(events).toHaveLength(2); expect(events[1]).toBe(events[0]);
      expect(p.identity.sign).toHaveBeenCalledTimes(signatures); expect(p.session.seal).toHaveBeenCalledTimes(seals);
      expect(rng).not.toHaveBeenCalled();
    } finally { rng.mockRestore(); }
  } finally { await outbox.shutdown(); }
});

test('persisted ciphertext, hashes and committed/fresh flags supply no replay authority', async () => {
  const p = ports(); markArchiveOnly(p.session);
  const record = { deliveryId: 'old', recipient: peer, receiptMode: 'RELAY_ACCEPTANCE_ONLY', state: 'QUEUED', attempts: 1,
    createdAt: 12000, deadlineAt: 42000, lastCode: null, relayOutcomes: [], ciphertext: new Uint8Array([1]), event: null };
  const publish = jest.fn();
  for (const claims of [{}, { committed: true }, { fresh: true, hash: 'e'.repeat(64) }]) {
    const o = createOutbox({ ...p, storage: { ...p.storage, list: () => [{ ...record, ...claims }] }, clock, delivery, relayCount: 1, publish });
    try { expect((await o.inspectStore()).ok).toBe(false); }
    finally { await o.shutdown(); }
  }
  expect(publish).not.toHaveBeenCalled(); expect(p.identity.sign).not.toHaveBeenCalled(); expect(p.session.seal).not.toHaveBeenCalled();
});

test('invitation module independently refuses a contained managed port before payload, KP, signer or RNG', async () => {
  const { createInvitations } = await import('../../src/sdk/invite.js');
  const p = ports(); markArchiveOnly(p.session);
  const invitations = createInvitations({ ...p, relays: [], delivery, clock, random: { nextUint32: () => 0 }, publicKey: own,
    call: async (holder, name, args) => ({ settled: 'value', value: await holder[name](...args) }),
    scan: () => ({ unknown: false, malformed: false }), checkAttempt: () => 'ok' });
  const getter = jest.fn(() => { throw Error('input accessed'); });
  const input = new Proxy({}, { get: getter, ownKeys: getter });
  const rng = jest.spyOn(globalThis.crypto, 'getRandomValues');
  try {
    for (const name of ['publishKeyPackage', 'invite', 'acceptInvite']) {
      expect(await invitations[name](input)).toEqual({ ok: false, code: 'E_SDK_SESSION_FAILED' });
    }
    expect(getter).not.toHaveBeenCalled(); expect(rng).not.toHaveBeenCalled();
    expect(p.session.createKeyPackage).not.toHaveBeenCalled(); expect(p.identity.sign).not.toHaveBeenCalled();
  } finally { rng.mockRestore(); invitations.freeze(); await invitations.dispose(); }
});

// ---------------------------------------------------------------------------------------------
// R3: the continuations of the outbox and the relay-set publication under containment. After
// the latch nothing of the attempt cycle makes progress, while the failure accounting C-DLV
// fixes (deadline, exhaustion, failed mirror write, unknown value) is unchanged and its codes
// stay in the closed set.
//
// O-level rig: one outbox driven through a fake publication seam. Every port, the sink, the
// fake attempt and the host backstop of the item annotate a ledger entry that samples the
// latch when the probe starts and when it ends; the ports keep `:get` and `:call` apart.
// ---------------------------------------------------------------------------------------------
const R3_PROGRESS_STATES = new Set(['QUEUED', 'IN_FLIGHT', 'RELAY_ACCEPTED_AWAITING_RECEIPT', 'RELAY_ACCEPTED', 'RECIPIENT_RECEIPT_RECEIVED']);
const R3_TERMINAL_STATES = new Set(['RELAY_ACCEPTED', 'RECIPIENT_RECEIPT_RECEIVED', 'FAILED_NOT_ACCEPTED', 'FAILED_NO_RECEIPT', 'CANCELLED', 'LOST_ON_SHUTDOWN']);
// Progress, forbidden once the latch is set: retry planning and arming, attempt start, event
// build, publication, acceptance, and the start of the mirror write of a non-terminal record.
function r3progress(name) {
  const [probe, detail] = name.split(' ');
  if (/^(random\.nextUint32|clock\.now|clock\.setTimer|identity\.getPublicKey|identity\.sign):(get|call)$/.test(probe)) return true;
  if (['publish', 'rng', 'session.seal', 'storage.put'].includes(probe)) return true;
  if (probe === 'sink' || probe === 'storage.update:call') return R3_PROGRESS_STATES.has(detail);
  if (probe === 'storage.update:get') return detail === undefined || R3_PROGRESS_STATES.has(detail);
  if (probe === 'acceptGate' || probe === 'latePublishGate') return detail !== 'false';
  return false;
}
let r3live = null;   // the rig that owns the host-timer and RNG spies: one at a time
function r3rig({ maxAttempts = 2, receiptMode = 'RELAY_ACCEPTANCE_ONLY', relayCount = 1, adopt = true } = {}) {
  if (r3live !== null) throw new Error('R3 scaffolding: one rig at a time');
  const settings = { maxAttempts, deadlineMs: 30000, perRelayTimeoutMs: 11000, receiptMode };
  const armed = [];
  const session = { seal: () => rig.probe('session.seal', () => ({ ciphertext: new Uint8Array([1]) })) };   // the containment source
  const latched = () => isArchiveOnly(session);
  const rig = { session, ledger: [], timers: [], host: [], attempts: [], events: [], records: [], published: [],
    time: 12000, phase: 'run', carrier: null, deliveryId: null, sent: null, seam: null, updateResult: () => true };
  rig.probe = (name, run = () => undefined) => {
    const entry = { name, before: latched(), after: null, phase: rig.phase };
    rig.ledger.push(entry);
    try {
      for (const spec of [...armed]) {
        if (spec.name !== name) continue;
        if (spec.skip > 0) { spec.skip -= 1; continue; }
        armed.splice(armed.indexOf(spec), 1);
        markArchiveOnly(session);
        rig.carrier = name;
      }
      return run(entry);
    } finally { entry.after = latched(); }
  };
  // The latch falls inside the next probe of that name, after `skip` earlier ones: that probe starts before it and ends after it.
  rig.arm = (name, skip = 0) => { armed.push({ name, skip }); };
  rig.revoke = () => { markArchiveOnly(session); rig.carrier = 'test'; };
  const port = (label, methods) => {
    const object = {};
    for (const [name, method] of Object.entries(methods)) {
      Object.defineProperty(object, name, { enumerable: true, configurable: true,
        get: () => rig.probe(`${label}.${name}:get`, () => (...args) => method(...args)) });
    }
    return object;
  };
  const clock = port('clock', {
    now: () => rig.probe('clock.now:call', () => rig.time),
    setTimer: (callback, ms) => rig.probe(`clock.setTimer:call ${ms}`, () => { const timer = { callback, ms }; rig.timers.push(timer); return timer; }),
    clearTimer: (timer) => rig.probe(`clock.clearTimer:call ${timer.ms}`),
  });
  const random = port('random', { nextUint32: () => rig.probe('random.nextUint32:call', () => 0) });
  const identity = port('identity', {
    getPublicKey: () => rig.probe('identity.getPublicKey:call', () => own),
    sign: () => rig.probe('identity.sign:call', () => new Uint8Array(64)),
  });
  const storage = { list: () => [], get: () => null, remove: () => true, put: () => rig.probe('storage.put', () => true) };
  Object.defineProperty(storage, 'update', { enumerable: true, configurable: true,
    get: () => rig.probe('storage.update:get', (read) => (id, record) => {
      read.name = `storage.update:get ${record.state}`;   // a read that no call follows keeps the bare name
      const flaw = R3_TERMINAL_STATES.has(record.state) && (record.ciphertext !== null || record.event !== null) ? ' !payload' : '';
      return rig.probe(`storage.update:call ${record.state}${flaw}`, () => { rig.records.push(record); return rig.updateResult(record); });
    }) });
  const onEvent = (event) => rig.probe(event.terminal ? `sink ${event.state} ${event.lastCode}` : `sink ${event.state}`, () => { rig.events.push(event); });
  const publish = (event) => rig.probe('publish', () => { rig.published.push(event); return rig.seam === null ? rig.attempt() : rig.seam(event); });
  // The fake attempt annotates the two gate assignments, every read of onOutcome, onSettled, outcomes and outcomes[i],
  // and the calls of onOutcome, onSettled and ignoreAcks.
  rig.attempt = (spec = {}) => {
    const state = { acceptGate: undefined, latePublishGate: undefined, outcome: null, settled: null,
      outcomes: spec.outcomes ?? new Array(relayCount).fill('PENDING') };
    const touch = (name, run = () => undefined) => rig.probe(`attempt.${name}`, () => {
      if (spec.throws?.includes(name)) throw new Error(`attempt.${name} refused`);
      return run();
    });
    const handle = { ignoreAcks: () => touch('ignoreAcks:call') };
    const member = (name, descriptor) => Object.defineProperty(handle, name, { enumerable: true, configurable: true, ...descriptor });
    for (const gate of ['acceptGate', 'latePublishGate']) {
      member(gate, { get: () => state[gate], set: (value) => touch(`${gate}:set`, () => { state[gate] = value; }) });
    }
    const onOutcome = (listener) => touch('onOutcome:call', () => {
      state.outcome = listener;
      if (spec.replay) { state.outcomes[spec.replay[0]] = spec.replay[1]; listener(...spec.replay); }
      return () => {};
    });
    const onSettled = (listener) => touch('onSettled:call', () => {
      state.settled = listener;
      if (spec.settleAtOnce) listener();
      return () => {};
    });
    member('onOutcome', { get: () => touch('onOutcome:get', () => (spec.missing?.includes('onOutcome') ? undefined : onOutcome)) });
    member('onSettled', { get: () => touch('onSettled:get', () => (spec.missing?.includes('onSettled') ? undefined : onSettled)) });
    const view = new Proxy(state.outcomes, { get: (target, key, receiver) => (typeof key === 'string' && /^[0-9]+$/.test(key)
      ? touch(`outcomes[${key}]:get`, () => target[key]) : Reflect.get(target, key, receiver)) });
    member('outcomes', { get: () => touch('outcomes:get', () => (Object.hasOwn(spec, 'outcomesValue') ? spec.outcomesValue : view)) });
    rig.attempts.push({ handle, state,
      report: (index, outcome) => { state.outcomes[index] = outcome; if (state.outcome !== null) state.outcome(index, outcome); },
      settle: () => { if (state.settled !== null) state.settled(); } });
    return handle;
  };
  // A gate is read as the relay module reads it: absent means consent, a throw means refusal. An answer
  // other than a refusal given with the latch set is progress.
  rig.consult = (attempt, gate) => {
    const installed = attempt.state[gate];
    let answer = 'absent';
    if (typeof installed === 'function') {
      try { answer = installed(0, attempt.handle) !== false ? 'true' : 'false'; } catch { answer = 'false'; }
    }
    if (answer !== 'false' && latched()) rig.ledger.push({ name: `${gate} ${answer}`, before: true, after: true, phase: rig.phase });
    return answer;
  };
  rig.fire = (ms) => {
    const timer = rig.timers.find((candidate) => candidate.ms === ms && candidate.fired !== true);
    if (timer === undefined) return false;
    timer.fired = true; timer.callback();
    return true;
  };
  rig.flush = async () => { for (let turn = 0; turn < 4; turn += 1) await pause(); };
  rig.snapshot = async () => {
    const got = rig.deliveryId === null ? null : await rig.outbox.getDelivery({ deliveryId: rig.deliveryId });
    if (got === null || got.ok !== true) return null;
    const { state, attempts, lastCode, relayOutcomes } = got.value;
    return { state, attempts, lastCode, relayOutcomes: relayOutcomes.map((entry) => entry.outcome) };
  };
  // Admit one item and let its first attempt run; resolves with the first attempt the seam returned, if any.
  rig.send = async () => {
    rig.sent = await rig.outbox.send({ recipient: peer, plaintext: new Uint8Array([9]) });
    if (rig.sent.ok === true) rig.deliveryId = rig.sent.value.deliveryId;
    await rig.flush();
    return rig.attempts[0];
  };
  // The host backstop of the item (deadlineMs + 1000) is captured and never left to the host; every other host timer passes through.
  const hostSet = globalThis.setTimeout, hostClear = globalThis.clearTimeout, hostRandom = globalThis.crypto.getRandomValues;
  const spies = [
    jest.spyOn(globalThis, 'setTimeout').mockImplementation((callback, delay, ...rest) => {
      if (delay !== settings.deadlineMs + 1000) return hostSet(callback, delay, ...rest);
      const backstop = { callback };
      rig.host.push(backstop);
      return backstop;
    }),
    jest.spyOn(globalThis, 'clearTimeout').mockImplementation((handle) => (rig.host.includes(handle)
      ? rig.probe('host.clearTimeout') : hostClear(handle))),
    jest.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation((array) => rig.probe('rng', () => hostRandom.call(globalThis.crypto, array))),
  ];
  rig.outbox = createOutbox({ storage, session, identity, clock, random, delivery: settings, relayCount, publish, onEvent });
  if (adopt) rig.outbox.adoptPublicKey(own);
  rig.close = async () => {
    try { await rig.outbox.shutdown(); } finally { for (const spy of spies) spy.mockRestore(); r3live = null; }
  };
  r3live = rig;
  return rig;
}
// The closing sequence of a case: the steady state, the deadline (the clock timer, or the host backstop
// alone), the terminal state, and a second firing of both, which does nothing.
async function r3finish(rig, by = 'clock') {
  await rig.flush();
  const steady = await rig.snapshot();
  rig.phase = 'deadline';
  const clockTimer = rig.timers.find((timer) => timer.ms === 30000), backstop = rig.host[0];
  if (by === 'clock') clockTimer?.callback(); else backstop?.callback();
  await rig.flush();
  const terminal = await rig.snapshot();
  rig.phase = 'again';
  clockTimer?.callback(); backstop?.callback();
  await rig.flush();
  const late = rig.ledger.filter((entry) => entry.before);   // started after the latch
  const kept = (phase) => late.filter((entry) => entry.phase === phase && !r3progress(entry.name)).map((entry) => entry.name);
  const codes = [...rig.events.map((event) => event.lastCode), ...rig.records.map((record) => record.lastCode), steady?.lastCode, terminal?.lastCode];
  return {
    carrier: rig.carrier,                                                              // where the latch fell
    safety: late.filter((entry) => r3progress(entry.name)).map((entry) => entry.name),  // progress started after the latch
    accounting: kept('run'),                                                            // everything else started after it, before the deadline
    steady,
    deadline: kept('deadline'),                                                         // and at the deadline
    terminal,
    again: rig.ledger.filter((entry) => entry.phase === 'again').map((entry) => entry.name),
    terminalEvents: rig.events.filter((event) => event.terminal).length,
    lastCodes: [...new Set(codes)].sort((a, b) => String(a).localeCompare(String(b))),
    published: rig.published.length,
  };
}
// One scenario run twice on fresh rigs: live (the latch step is skipped) and revoked.
async function r3pair(options, scenario) {
  const run = async (revoked) => {
    const rig = r3rig(options);
    try { return await scenario(rig, (step) => { if (revoked) step(); }); } finally { await rig.close(); }
  };
  return { live: await run(false), revoked: await run(true) };
}
const FNA = 'FAILED_NOT_ACCEPTED', FNR = 'FAILED_NO_RECEIPT', AWAITING = 'RELAY_ACCEPTED_AWAITING_RECEIPT';
const r3snap = (state, attempts, relayOutcomes, lastCode = null) => ({ state, attempts, lastCode, relayOutcomes });
const r3row = (fields) => ({ carrier: 'test', safety: [], accounting: [], again: [], terminalEvents: 1, lastCodes: [null], published: 1, ...fields });
// The fixed accounting of one terminal failure transition, by cause.
const r3record = (state, code = null) => [`sink ${state} ${code}`, `storage.update:get ${state}`, `storage.update:call ${state}`];
const R3_BY_CLOCK = ['host.clearTimeout'];                                  // the clock deadline fired: its host twin is cleared
const R3_BY_HOST = ['clock.clearTimer:get', 'clock.clearTimer:call 30000'];   // the host backstop fired: its clock twin is cleared
const R3_BOTH = [...R3_BY_CLOCK, ...R3_BY_HOST];                            // another cause: both handles are cleared
const R3_RETRY = ['clock.clearTimer:get', 'clock.clearTimer:call 500'];
const R3_ACKS = ['attempt.ignoreAcks:call'];
const r3settle = (attempt, outcome = 'TIMED_OUT') => { attempt.report(0, outcome); attempt.settle(); };

// --- R3.1 to R3.8: retry planning, retry arming and attempt start --------------------------------
// An attempt with attempts left settles without an acceptance; `latch` places the revocation.
const r3retry = (latch) => r3pair({}, async (rig, revoked) => {
  const attempt = await rig.send();
  revoked(() => latch(rig));
  r3settle(attempt);
  return r3finish(rig);
});
const R3_NO_RETRY = { steady: r3snap('IN_FLIGHT', 1, ['TIMED_OUT']), deadline: [...R3_BY_CLOCK, ...r3record(FNA)], terminal: r3snap(FNA, 1, ['TIMED_OUT']) };
const R3_QUEUED = { steady: r3snap('QUEUED', 1, ['TIMED_OUT']), deadline: [...R3_BY_CLOCK, ...r3record(FNA)], terminal: r3snap(FNA, 1, ['TIMED_OUT']) };
for (const [id, title, latch, expected] of [
  ['1a', 'an attempt settled after the latch with attempts left plans no retry', (rig) => rig.revoke(), R3_NO_RETRY],
  ['2a', 'revocation inside the nextUint32 getter: the draw is not called', (rig) => rig.arm('random.nextUint32:get'), { ...R3_NO_RETRY, carrier: 'random.nextUint32:get' }],
  ['2b', 'revocation inside the nextUint32 call: the planning clock is not read', (rig) => rig.arm('random.nextUint32:call'), { ...R3_NO_RETRY, carrier: 'random.nextUint32:call' }],
  ['3a', 'revocation inside the planning clock getter: now is not called', (rig) => rig.arm('clock.now:get'), { ...R3_NO_RETRY, carrier: 'clock.now:get' }],
  ['3b', 'revocation inside the planning clock call: the decision is discarded', (rig) => rig.arm('clock.now:call'), { ...R3_NO_RETRY, carrier: 'clock.now:call' }],
  ['4', 'the QUEUED sink revokes: no retry timer is armed and the QUEUED record is not written', (rig) => rig.arm('sink QUEUED'), { ...R3_QUEUED, carrier: 'sink QUEUED' }],
  ['5a', 'revocation inside the update getter of a non-terminal record: update is not called', (rig) => rig.arm('storage.update:get'),
    { ...R3_QUEUED, carrier: 'storage.update:get', deadline: [...R3_BY_CLOCK, ...R3_RETRY, ...r3record(FNA)] }],
  ['6a', 'revocation inside the retry setTimer getter: setTimer is not called and the QUEUED record is not written', (rig) => rig.arm('clock.setTimer:get'),
    { ...R3_QUEUED, carrier: 'clock.setTimer:get' }],
]) {
  test(`R3.${id} ${title}; the deadline fails the item with a null code`, async () => {
    const { live, revoked } = await r3retry(latch);
    expect(live.steady).toEqual(r3snap('QUEUED', 1, ['TIMED_OUT']));   // live control: the same settle plans and arms the retry
    expect(revoked).toEqual(r3row(expected));
  });
}

test('R3.1b an exhausted attempt settled after the latch fails at once with a null code and touches no port', async () => {
  const { live, revoked } = await r3pair({ maxAttempts: 1 }, async (rig, revoked) => {
    const attempt = await rig.send();
    revoked(() => rig.revoke());
    r3settle(attempt);
    return r3finish(rig);
  });
  const exhausted = { steady: r3snap(FNA, 1, ['TIMED_OUT']), deadline: [], terminal: r3snap(FNA, 1, ['TIMED_OUT']) };
  expect(live).toEqual(r3row({ ...exhausted, carrier: null }));
  expect(revoked).toEqual(r3row({ ...exhausted, accounting: [...R3_BOTH, ...r3record(FNA)] }));
});

test('R3.5b a mirror write already started that revokes and reports a failure fails the item once with E_SDK_STORAGE_FAILED', async () => {
  const { live, revoked } = await r3pair({}, async (rig, revoked) => {
    const attempt = await rig.send();
    rig.updateResult = (record) => record.state !== 'QUEUED';
    revoked(() => rig.arm('storage.update:call QUEUED'));
    r3settle(attempt);
    return r3finish(rig);
  });
  const failed = { steady: r3snap(FNA, 1, ['TIMED_OUT'], 'E_SDK_STORAGE_FAILED'), deadline: [], terminal: r3snap(FNA, 1, ['TIMED_OUT'], 'E_SDK_STORAGE_FAILED'),
    lastCodes: ['E_SDK_STORAGE_FAILED', null] };
  expect(live).toEqual(r3row({ ...failed, carrier: null }));
  expect(revoked).toEqual(r3row({ ...failed, carrier: 'storage.update:call QUEUED',
    accounting: [...R3_BOTH, ...R3_RETRY, ...r3record(FNA, 'E_SDK_STORAGE_FAILED')] }));
});

test('R3.6b revocation inside the retry setTimer call: the QUEUED record is not written and the armed retry starts no attempt; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3pair({}, async (rig, revoked) => {
    const attempt = await rig.send();
    revoked(() => rig.arm('clock.setTimer:call 500'));
    r3settle(attempt);
    await rig.flush();
    rig.fire(500);
    return r3finish(rig);
  });
  expect({ steady: live.steady, published: live.published }).toEqual({ steady: r3snap('IN_FLIGHT', 2, ['PENDING']), published: 2 });
  expect(revoked).toEqual(r3row({ ...R3_QUEUED, carrier: 'clock.setTimer:call 500' }));
});

test('R3.7 a retry timer that fires after the latch starts no attempt; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3pair({}, async (rig, revoked) => {
    r3settle(await rig.send());
    await rig.flush();
    revoked(() => rig.revoke());
    rig.fire(500);
    return r3finish(rig);
  });
  expect({ steady: live.steady, published: live.published }).toEqual({ steady: r3snap('IN_FLIGHT', 2, ['PENDING']), published: 2 });
  expect(revoked).toEqual(r3row(R3_QUEUED));
});

test('R3.8c the IN_FLIGHT sink of a retry revokes: nothing is published, the record is not written and the mirrored REJECTED stays; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3pair({}, async (rig, revoked) => {
    r3settle(await rig.send(), 'REJECTED');
    await rig.flush();
    revoked(() => rig.arm('sink IN_FLIGHT'));
    rig.fire(500);
    return r3finish(rig);
  });
  expect({ steady: live.steady, published: live.published }).toEqual({ steady: r3snap('IN_FLIGHT', 2, ['PENDING']), published: 2 });
  expect(revoked).toEqual(r3row({ carrier: 'sink IN_FLIGHT', steady: r3snap('IN_FLIGHT', 2, ['REJECTED']),
    deadline: [...R3_BY_CLOCK, ...r3record(FNA)], terminal: r3snap(FNA, 2, ['REJECTED']) }));
});

// The latch falls inside one probe of the first attempt; `skip` earlier probes of that name are live.
const r3first = (name, skip, options) => r3pair(options, async (rig, revoked) => {
  revoked(() => rig.arm(name, skip));
  await rig.send();
  return r3finish(rig);
});
const R3_UNSTARTED = { steady: r3snap('QUEUED', 0, ['PENDING']), deadline: [...R3_BY_CLOCK, ...r3record(FNA)], terminal: r3snap(FNA, 0, ['PENDING']) };
const R3_UNPUBLISHED = { steady: r3snap('IN_FLIGHT', 1, ['PENDING']), deadline: [...R3_BY_CLOCK, ...r3record(FNA)], terminal: r3snap(FNA, 1, ['PENDING']) };
// The clock.now readings of one send, in order: 0 pre-write, 1 admission, 2 before the attempt, 3 created_at, 4 after the signature.
for (const [id, title, name, skip, options, expected] of [
  ['8a', 'revocation inside the pre-attempt clock getter: now is not called and no attempt starts', 'clock.now:get', 2, {}, R3_UNSTARTED],
  ['8b', 'revocation inside the pre-attempt clock call: no attempt starts', 'clock.now:call', 2, {}, R3_UNSTARTED],
  ['11a', 'sign revokes and returns a valid signature: the signature is discarded', 'identity.sign:call', 0, {}, R3_UNPUBLISHED],
  ['11b1', 'revocation inside the post-signature clock getter: now is not called and nothing is published', 'clock.now:get', 4, {}, R3_UNPUBLISHED],
  ['11b2', 'revocation inside the post-signature clock call: nothing is published', 'clock.now:call', 4, {}, R3_UNPUBLISHED],
  ['14a', 'revocation inside the created_at clock getter: now is not called', 'clock.now:get', 3, {}, R3_UNPUBLISHED],
  ['14b', 'revocation inside the getPublicKey getter: the method is not called', 'identity.getPublicKey:get', 0, { adopt: false }, R3_UNPUBLISHED],
]) {
  test(`R3.${id} ${title}; the deadline fails the item with a null code`, async () => {
    const { live, revoked } = await r3first(name, skip, options);
    expect({ steady: live.steady, published: live.published }).toEqual({ steady: r3snap('IN_FLIGHT', 1, ['PENDING']), published: 1 });
    expect(revoked).toEqual(r3row({ ...expected, carrier: name, published: 0 }));
  });
}

// --- R3.9 and R3.15: the deadline acts after the latch -------------------------------------------
const R3_PENDING = { steady: r3snap('IN_FLIGHT', 1, ['PENDING']), terminal: r3snap(FNA, 1, ['PENDING']) };
for (const [id, title, latch, by, expected] of [
  ['9a', 'the clock deadline after the latch', (rig) => rig.revoke(), 'clock', { deadline: [...R3_BY_CLOCK, ...R3_ACKS, ...r3record(FNA)] }],
  ['9b', 'the host backstop alone after the latch', (rig) => rig.revoke(), 'host', { deadline: [...R3_BY_HOST, ...R3_ACKS, ...r3record(FNA)] }],
  ['9c', 'the host backstop whose clearTimer getter revokes', (rig) => rig.arm('clock.clearTimer:get'), 'host',
    { carrier: 'clock.clearTimer:get', deadline: ['clock.clearTimer:call 30000', ...R3_ACKS, ...r3record(FNA)] }],
  ['9d', 'the host backstop whose clearTimer call revokes', (rig) => rig.arm('clock.clearTimer:call 30000'), 'host',
    { carrier: 'clock.clearTimer:call 30000', deadline: [...R3_ACKS, ...r3record(FNA)] }],
]) {
  test(`R3.${id} ${title} fails a pending item once with a null code and exactly the terminal accounting`, async () => {
    const { live, revoked } = await r3pair({}, async (rig, revoked) => {
      await rig.send();
      revoked(() => latch(rig));
      return r3finish(rig, by);
    });
    expect(live).toEqual(r3row({ ...R3_PENDING, carrier: null, deadline: [] }));
    expect(revoked).toEqual(r3row({ ...R3_PENDING, ...expected }));
  });
}

test('R3.15 every non-terminal state reaches its terminal failure at the deadline after the latch, by the clock timer and by the host backstop alone', async () => {
  const states = {
    'QUEUED with a retry armed': { options: {}, reach: async (rig) => { r3settle(await rig.send()); await rig.flush(); },
      steady: r3snap('QUEUED', 1, ['TIMED_OUT']), terminal: r3snap(FNA, 1, ['TIMED_OUT']), rest: [...R3_RETRY, ...r3record(FNA)] },
    'IN_FLIGHT with a pending attempt': { options: {}, reach: (rig) => rig.send(),
      steady: r3snap('IN_FLIGHT', 1, ['PENDING']), terminal: r3snap(FNA, 1, ['PENDING']), rest: [...R3_ACKS, ...r3record(FNA)] },
    'awaiting the receipt': { options: { receiptMode: 'RECIPIENT_RECEIPT' }, reach: async (rig) => { (await rig.send()).report(0, 'ACCEPTED'); await rig.flush(); },
      steady: r3snap(AWAITING, 1, ['ACCEPTED']), terminal: r3snap(FNR, 1, ['ACCEPTED']), rest: r3record(FNR) },
  };
  const observed = {}, expected = {};
  for (const [name, state] of Object.entries(states)) {
    for (const [by, first] of [['clock', R3_BY_CLOCK], ['host', R3_BY_HOST]]) {
      const rig = r3rig(state.options);
      try { await state.reach(rig); rig.revoke(); observed[`${name}, by ${by}`] = await r3finish(rig, by); } finally { await rig.close(); }
      expected[`${name}, by ${by}`] = r3row({ steady: state.steady, deadline: [...first, ...state.rest], terminal: state.terminal });
    }
  }
  expect(observed).toEqual(expected);
});

// --- R3.10: relay outcomes and the two gates after the latch -------------------------------------
const R3_UNACCEPTED = { ...R3_PENDING, deadline: [...R3_BY_CLOCK, ...R3_ACKS, ...r3record(FNA)] };
const R3_AWAITING = { steady: r3snap(AWAITING, 1, ['ACCEPTED']), deadline: [...R3_BY_CLOCK, ...r3record(FNR)], terminal: r3snap(FNR, 1, ['ACCEPTED']) };
for (const [id, title, latch, expected] of [
  ['10a', 'an ACCEPTED reported after the latch is not recorded and reads no clock', (rig) => rig.revoke(), R3_UNACCEPTED],
  ['10i', 'an ACCEPTED whose late-publication clock call revokes is not recorded', (rig) => rig.arm('clock.now:call'), { ...R3_UNACCEPTED, carrier: 'clock.now:call' }],
  ['10j', 'an ACCEPTED past the deadline whose second clock getter revokes: now is not called and no transition happens in the callback',
    (rig) => { rig.time = 42000; rig.arm('clock.now:get', 1); }, { ...R3_UNACCEPTED, carrier: 'clock.now:get' }],
]) {
  test(`R3.${id} ${title}; the deadline fails the item with a null code`, async () => {
    const { live, revoked } = await r3pair({}, async (rig, revoked) => {
      const attempt = await rig.send();
      revoked(() => latch(rig));
      attempt.report(0, 'ACCEPTED');
      return r3finish(rig);
    });
    expect(live.steady).toEqual(r3snap('RELAY_ACCEPTED', 1, ['ACCEPTED']));   // live control: the same report is recorded
    expect(revoked).toEqual(r3row(expected));
  });
}

test('R3.10b a relay outcome outside the closed set reported after the latch fails the item at once with E_SDK_UNKNOWN_CODE', async () => {
  const { live, revoked } = await r3pair({}, async (rig, revoked) => {
    const attempt = await rig.send();
    revoked(() => rig.revoke());
    attempt.report(0, 'BOGUS');
    return r3finish(rig);
  });
  const unknown = { steady: r3snap(FNA, 1, ['PENDING'], 'E_SDK_UNKNOWN_CODE'), deadline: [], terminal: r3snap(FNA, 1, ['PENDING'], 'E_SDK_UNKNOWN_CODE'),
    lastCodes: ['E_SDK_UNKNOWN_CODE', null] };
  expect(live).toEqual(r3row({ ...unknown, carrier: null }));
  expect(revoked).toEqual(r3row({ ...unknown, accounting: [...R3_ACKS, ...R3_BOTH, ...r3record(FNA, 'E_SDK_UNKNOWN_CODE')] }));
});

test('R3.10l TIMED_OUT, REJECTED and UNREACHABLE reported after the latch are mirrored in memory and touch nothing; the deadline fails the item with a null code', async () => {
  const mirrored = ['TIMED_OUT', 'REJECTED', 'UNREACHABLE'];
  const { live, revoked } = await r3pair({ relayCount: 3 }, async (rig, revoked) => {
    const attempt = await rig.send();
    revoked(() => rig.revoke());
    mirrored.forEach((outcome, index) => attempt.report(index, outcome));
    return r3finish(rig);
  });
  expect(live.steady).toEqual(r3snap('IN_FLIGHT', 1, mirrored));
  expect(revoked).toEqual(r3row({ steady: r3snap('IN_FLIGHT', 1, mirrored), deadline: [...R3_BY_CLOCK, ...R3_ACKS, ...r3record(FNA)],
    terminal: r3snap(FNA, 1, mirrored) }));
});

for (const [id, title, gate, latch, carrier] of [
  ['10c1', 'acceptGate consulted after the latch for an IN_FLIGHT item refuses without reading the clock', 'acceptGate', (rig) => rig.revoke(), 'test'],
  ['10d', 'latePublishGate consulted after the latch refuses without reading the clock', 'latePublishGate', (rig) => rig.revoke(), 'test'],
  ['10e', 'acceptGate whose clock getter revokes refuses and does not call now', 'acceptGate', (rig) => rig.arm('clock.now:get'), 'clock.now:get'],
  ['10f', 'acceptGate whose clock call revokes refuses', 'acceptGate', (rig) => rig.arm('clock.now:call'), 'clock.now:call'],
  ['10g', 'latePublishGate whose clock getter revokes refuses and does not call now', 'latePublishGate', (rig) => rig.arm('clock.now:get'), 'clock.now:get'],
  ['10h', 'latePublishGate whose clock call revokes refuses', 'latePublishGate', (rig) => rig.arm('clock.now:call'), 'clock.now:call'],
]) {
  test(`R3.${id} ${title}; the deadline fails the item with a null code`, async () => {
    const { live, revoked } = await r3pair({}, async (rig, revoked) => {
      const attempt = await rig.send();
      revoked(() => latch(rig));
      const answer = rig.consult(attempt, gate);
      return { ...(await r3finish(rig)), answer };
    });
    expect(live.answer).toBe('true');   // live control: the same consultation consents
    expect(revoked).toEqual(r3row({ ...R3_UNACCEPTED, carrier, answer: 'false' }));
  });
}

test('R3.10c2 acceptGate consulted after the latch for an item awaiting its receipt refuses; the deadline fails the item with FAILED_NO_RECEIPT and a null code', async () => {
  const { live, revoked } = await r3pair({ receiptMode: 'RECIPIENT_RECEIPT' }, async (rig, revoked) => {
    const attempt = await rig.send();
    attempt.report(0, 'ACCEPTED');
    await rig.flush();
    revoked(() => rig.revoke());
    const answer = rig.consult(attempt, 'acceptGate');
    return { ...(await r3finish(rig)), answer };
  });
  expect(live.answer).toBe('true');
  expect(revoked).toEqual(r3row({ ...R3_AWAITING, answer: 'false' }));
});

test('R3.10k the AWAITING_RECEIPT sink revokes with a receipt held: no receipt transition follows and the record is not written; the deadline fails the item with FAILED_NO_RECEIPT and a null code', async () => {
  const { live, revoked } = await r3pair({ receiptMode: 'RECIPIENT_RECEIPT' }, async (rig, revoked) => {
    const attempt = await rig.send();
    const held = await rig.outbox.acceptReceipt({ eventId: rig.published[0].id, recipient: peer });
    revoked(() => rig.arm(`sink ${AWAITING}`));
    attempt.report(0, 'ACCEPTED');
    return { ...(await r3finish(rig)), held };
  });
  const held = { ok: true, value: { accepted: true, deliveryId: 'd1' } };
  expect({ steady: live.steady, held: live.held }).toEqual({ steady: r3snap('RECIPIENT_RECEIPT_RECEIVED', 1, ['ACCEPTED']), held });
  expect(revoked).toEqual(r3row({ ...R3_AWAITING, carrier: `sink ${AWAITING}`, held }));
});

// --- R3.12: the continuation of publish ----------------------------------------------------------
// `shape` builds what the seam returns; `latch` places the revocation; `after` reads the gates or the wiring.
const r3publish = (shape, latch, after = () => ({})) => r3pair({}, async (rig, revoked) => {
  rig.seam = () => shape(rig);
  revoked(() => latch(rig));
  await rig.send();
  const extra = after(rig);
  return { ...(await r3finish(rig)), ...extra };
});
const r3gates = (rig) => ({ gates: { acceptGate: rig.consult(rig.attempts[0], 'acceptGate'), latePublishGate: rig.consult(rig.attempts[0], 'latePublishGate') } });
const R3_REFUSING = { acceptGate: 'false', latePublishGate: 'false' };
const R3_INTERNAL = r3snap(FNA, 1, ['PENDING'], 'E_SDK_INTERNAL');
// The uses of a well-formed attempt, in order: the two gates first.
const R3_WIRING = ['attempt.acceptGate:set', 'attempt.latePublishGate:set', 'attempt.onOutcome:get', 'attempt.onSettled:get', 'attempt.outcomes:get',
  'attempt.onOutcome:get', 'attempt.onOutcome:call', 'attempt.onSettled:get', 'attempt.onSettled:call', 'attempt.outcomes[0]:get'];

test('R3.12a publish revokes and returns a well-formed attempt: it is wired, and both gates exist and refuse without a port; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3publish((rig) => rig.attempt(), (rig) => rig.arm('publish'), r3gates);
  expect(live.gates).toEqual({ acceptGate: 'true', latePublishGate: 'true' });
  expect({ ...revoked, accounting: [...revoked.accounting].sort() }).toEqual(r3row({ ...R3_UNACCEPTED, carrier: 'publish',
    accounting: [...R3_WIRING].sort(), gates: R3_REFUSING }));
});

test('R3.12b publish revokes and returns an attempt without onOutcome and onSettled: both gates are assigned first and no code is recorded; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3publish((rig) => rig.attempt({ missing: ['onOutcome', 'onSettled'] }), (rig) => rig.arm('publish'), r3gates);
  expect(live.steady).toEqual(R3_INTERNAL);   // live control: the same defect is an internal fault
  expect(revoked).toEqual(r3row({ ...R3_UNPUBLISHED, carrier: 'publish', accounting: R3_WIRING.slice(0, 3), gates: R3_REFUSING }));
});

test('R3.12c the gates are the first use of the attempt: a revocation inside the onOutcome getter or the outcomes getter finds them installed', async () => {
  const observed = {}, expected = {};
  for (const [name, rest] of [['attempt.onOutcome:get', R3_WIRING.slice(3)], ['attempt.outcomes:get', R3_WIRING.slice(5)]]) {
    const { live, revoked } = await r3publish((rig) => rig.attempt(), (rig) => rig.arm(name), (rig) => ({ ...r3gates(rig),
      first: rig.ledger.filter((entry) => entry.name.startsWith('attempt.')).slice(0, 2)
        .map((entry) => `${entry.name} ${entry.after ? 'after' : 'before'} the latch`) }));
    expect(live.gates).toEqual({ acceptGate: 'true', latePublishGate: 'true' });
    observed[name] = revoked;
    expected[name] = r3row({ ...R3_UNACCEPTED, carrier: name, accounting: rest, gates: R3_REFUSING,
      first: ['attempt.acceptGate:set before the latch', 'attempt.latePublishGate:set before the latch'] });
  }
  expect(observed).toEqual(expected);
});

test('R3.12d the onOutcome registration revokes and replays ACCEPTED: the acceptance is not recorded and no clock is read; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3publish((rig) => rig.attempt({ replay: [0, 'ACCEPTED'] }), (rig) => rig.arm('attempt.onOutcome:call'));
  expect(live.steady).toEqual(r3snap('RELAY_ACCEPTED', 1, ['ACCEPTED']));
  expect(revoked).toEqual(r3row({ ...R3_UNACCEPTED, carrier: 'attempt.onOutcome:call', accounting: R3_WIRING.slice(7) }));
});

test('R3.12e the onSettled registration revokes and fires at once: no retry is planned; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3publish((rig) => rig.attempt({ settleAtOnce: true }), (rig) => rig.arm('attempt.onSettled:call'));
  expect(live.steady).toEqual(r3snap('QUEUED', 1, ['PENDING']));
  expect(revoked).toEqual(r3row({ ...R3_UNPUBLISHED, carrier: 'attempt.onSettled:call', accounting: R3_WIRING.slice(9) }));
});

test('R3.12f outcomes[0] revokes in the scan and reads ACCEPTED: the acceptance is not recorded and no clock is read; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3publish((rig) => rig.attempt({ outcomes: ['ACCEPTED'] }), (rig) => rig.arm('attempt.outcomes[0]:get'));
  expect(live.steady).toEqual(r3snap('RELAY_ACCEPTED', 1, ['ACCEPTED']));
  expect(revoked).toEqual(r3row({ ...R3_UNACCEPTED, carrier: 'attempt.outcomes[0]:get' }));
});

test('R3.12g the acceptGate setter revokes: latePublishGate is still installed, once, and refuses', async () => {
  const { revoked } = await r3publish((rig) => rig.attempt(), (rig) => rig.arm('attempt.acceptGate:set'), (rig) => ({
    installed: [typeof rig.attempts[0].state.acceptGate, typeof rig.attempts[0].state.latePublishGate],
    lateGateSets: rig.ledger.filter((entry) => entry.before && entry.name === 'attempt.latePublishGate:set').length,
    answer: rig.consult(rig.attempts[0], 'latePublishGate'),
  }));
  const { accounting, ...row } = revoked;
  const expected = r3row({ ...R3_UNACCEPTED, carrier: 'attempt.acceptGate:set', installed: ['function', 'function'], lateGateSets: 1, answer: 'false' });
  delete expected.accounting;
  expect(accounting.filter((name) => !name.startsWith('attempt.'))).toEqual([]);   // after the latch only the wiring of the attempt
  expect(row).toEqual(expected);
});

test('R3.12h publish revokes and returns null or a number: no code is recorded; the deadline fails the item with a null code', async () => {
  const observed = {}, expected = {};
  for (const [name, value] of [['null', null], ['a number', 7]]) {
    const { live, revoked } = await r3publish(() => value, (rig) => rig.arm('publish'));
    expect(live.steady).toEqual(R3_INTERNAL);
    observed[name] = revoked;
    expected[name] = r3row({ ...R3_UNPUBLISHED, carrier: 'publish' });
  }
  expect(observed).toEqual(expected);
});

test('R3.12i publish revokes and throws: no code is recorded; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3publish(() => { throw new Error('seam refused'); }, (rig) => rig.arm('publish'));
  expect(live.steady).toEqual(R3_INTERNAL);
  expect(revoked).toEqual(r3row({ ...R3_UNPUBLISHED, carrier: 'publish' }));
});

test('R3.12j without a revocation each defect of the publish result still fails the item at once with E_SDK_INTERNAL', async () => {
  const defects = {
    'the seam throws': () => { throw new Error('seam refused'); },
    'the seam returns null': () => null,
    'onOutcome and onSettled are absent': (rig) => rig.attempt({ missing: ['onOutcome', 'onSettled'] }),
    'outcomes is not an array': (rig) => rig.attempt({ outcomesValue: 'none' }),
    'the acceptGate setter throws': (rig) => rig.attempt({ throws: ['acceptGate:set'] }),
    'the onOutcome registration throws': (rig) => rig.attempt({ throws: ['onOutcome:call'] }),
    'the onSettled registration throws': (rig) => rig.attempt({ throws: ['onSettled:call'] }),
  };
  const observed = {}, expected = {};
  for (const [name, shape] of Object.entries(defects)) {
    const rig = r3rig();
    try {
      rig.seam = () => shape(rig);
      await rig.send();
      observed[name] = { item: await rig.snapshot(), terminalEvents: rig.events.filter((event) => event.terminal).length };
    } finally { await rig.close(); }
    expected[name] = { item: R3_INTERNAL, terminalEvents: 1 };
  }
  expect(observed).toEqual(expected);
});

for (const [id, member] of [['12k', 'onOutcome'], ['12l', 'onSettled']]) {
  test(`R3.${id} the ${member} registration revokes and throws: no code is recorded; the deadline fails the item with a null code`, async () => {
    const { live, revoked } = await r3publish((rig) => rig.attempt({ throws: [`${member}:call`] }), (rig) => rig.arm(`attempt.${member}:call`), r3gates);
    expect(live.steady).toEqual(R3_INTERNAL);
    expect(revoked).toEqual(r3row({ ...R3_UNACCEPTED, carrier: `attempt.${member}:call`, gates: R3_REFUSING }));
  });
}

test('R3.12m the acceptGate setter revokes and throws: latePublishGate is still tried and no code is recorded; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3publish((rig) => rig.attempt({ throws: ['acceptGate:set'] }), (rig) => rig.arm('attempt.acceptGate:set'),
    (rig) => ({ answer: rig.consult(rig.attempts[0], 'latePublishGate') }));
  expect(live.steady).toEqual(R3_INTERNAL);
  expect(revoked).toEqual(r3row({ ...R3_UNACCEPTED, carrier: 'attempt.acceptGate:set', accounting: R3_WIRING.slice(1, 5), answer: 'false' }));
});

test('R3.12n publish revokes and returns an attempt whose outcomes is not an array: both gates are assigned first and no code is recorded; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3publish((rig) => rig.attempt({ outcomesValue: 'none' }), (rig) => rig.arm('publish'), r3gates);
  expect(live.steady).toEqual(R3_INTERNAL);
  expect(revoked).toEqual(r3row({ ...R3_UNPUBLISHED, carrier: 'publish', accounting: R3_WIRING.slice(0, 5), gates: R3_REFUSING }));
});

// --- R3.13: a live terminal transition whose own steps revoke ------------------------------------
for (const [id, title, reach, name, expected] of [
  ['13a', 'ignoreAcks revokes', (rig) => rig.send(), 'attempt.ignoreAcks:call', { ...R3_PENDING, deadline: r3record(FNA) }],
  ['13b', 'the terminal sink revokes', (rig) => rig.send(), `sink ${FNA} null`, { ...R3_PENDING, deadline: r3record(FNA).slice(1) }],
  ['13c', 'clearTimer of the retry revokes', async (rig) => { r3settle(await rig.send()); await rig.flush(); }, 'clock.clearTimer:call 500',
    { steady: r3snap('QUEUED', 1, ['TIMED_OUT']), deadline: r3record(FNA), terminal: r3snap(FNA, 1, ['TIMED_OUT']) }],
]) {
  test(`R3.${id} a live deadline transition in which ${title} completes with exactly its remaining accounting`, async () => {
    const { live, revoked } = await r3pair({}, async (rig, revoked) => {
      await reach(rig);
      revoked(() => rig.arm(name));
      return r3finish(rig);
    });
    expect(live).toEqual(r3row({ ...expected, carrier: null, deadline: [] }));
    expect(revoked).toEqual(r3row({ ...expected, carrier: name }));
  });
}

// --- R3.16: acceptReceipt, the item-side seam of the inbound receipts ----------------------------
const R3_REFUSED = { ok: false, code: 'E_SDK_SESSION_FAILED' };
const R3_RECEIPT_TAKEN = { ok: true, value: { accepted: true, deliveryId: 'd1' } };
const R3_RECEIVED = r3snap('RECIPIENT_RECEIPT_RECEIVED', 1, ['ACCEPTED']);
// A RECIPIENT_RECEIPT item, accepted by the relay or still IN_FLIGHT; then the latch, then acceptReceipt.
const r3receipt = (accepted, latch) => r3pair({ receiptMode: 'RECIPIENT_RECEIPT' }, async (rig, revoked) => {
  const attempt = await rig.send();
  if (accepted) { attempt.report(0, 'ACCEPTED'); await rig.flush(); }
  revoked(() => latch(rig));
  const result = await rig.outbox.acceptReceipt({ eventId: rig.published[0].id, recipient: peer });
  return { ...(await r3finish(rig)), result };
});
for (const [id, title, latch, carrier] of [
  ['16a', 'revocation inside the clock getter: now is not called', (rig) => rig.arm('clock.now:get'), 'clock.now:get'],
  ['16b', 'revocation inside the clock call with a valid reading', (rig) => rig.arm('clock.now:call'), 'clock.now:call'],
  ['16c', 'revocation inside the clock call with an invalid reading: no code is recorded', (rig) => { rig.time = Number.NaN; rig.arm('clock.now:call'); }, 'clock.now:call'],
  ['16d', 'revocation inside the clock call with an expired reading: no transition inside the call', (rig) => { rig.time = 42000; rig.arm('clock.now:call'); }, 'clock.now:call'],
  ['16g', 'already contained at entry: no port is touched', (rig) => rig.revoke(), 'test'],
]) {
  test(`R3.${id} acceptReceipt for an item awaiting its receipt, ${title}; it is refused and the deadline fails the item with FAILED_NO_RECEIPT and a null code`, async () => {
    const { live, revoked } = await r3receipt(true, latch);
    expect({ result: live.result, steady: live.steady }).toEqual({ result: R3_RECEIPT_TAKEN, steady: R3_RECEIVED });
    expect(revoked).toEqual(r3row({ ...R3_AWAITING, carrier, result: R3_REFUSED }));
  });
}

test('R3.16e acceptReceipt for an IN_FLIGHT item whose clock call revokes holds no receipt and is refused; the deadline fails the item with a null code', async () => {
  const { live, revoked } = await r3receipt(false, (rig) => rig.arm('clock.now:call'));
  expect(live.result).toEqual(R3_RECEIPT_TAKEN);
  expect(revoked).toEqual(r3row({ ...R3_UNACCEPTED, carrier: 'clock.now:call', result: R3_REFUSED }));
});

test('R3.16f acceptReceipt without a revocation records RECIPIENT_RECEIPT_RECEIVED once', async () => {
  const { live } = await r3receipt(true, () => {});
  expect(live).toEqual(r3row({ carrier: null, result: R3_RECEIPT_TAKEN, steady: R3_RECEIVED, deadline: [], terminal: R3_RECEIVED }));
});

// ---------------------------------------------------------------------------------------------
// R3, C level: a real client on loopback relays, for the four points where the client hands a
// publication to a relay set. The journal annotates the client clock (a read of setTimer apart
// from its call), identity.sign, the client events and every EVENT frame a client socket
// sends; each entry samples the latch when it starts. The clock timers are captured and fired
// by the test, and a revocation is armed by a probe: nothing depends on real time.
// ---------------------------------------------------------------------------------------------
async function recordingRelay({ held = false, acceptEvents = false } = {}) {
  const waiting = [];                                   // handshakes not answered yet
  let admit = !held;
  const sockets = [];                                   // one record per accepted connection
  const server = new WebSocketServer({ host: '127.0.0.1', port: 0,
    verifyClient: (_info, done) => { if (admit) done(true); else waiting.push(done); } });
  await new Promise((r) => server.once('listening', r));
  server.on('connection', (s) => {
    const record = { socket: s, frames: [], closed: new Promise((r) => s.once('close', r)) };
    sockets.push(record);
    s.on('message', (raw) => {
      const f = JSON.parse(String(raw));
      record.frames.push(f);
      if (f[0] === 'REQ') s.send(JSON.stringify(['EOSE', f[1]]));
      if (f[0] === 'EVENT' && acceptEvents) s.send(JSON.stringify(['OK', f[1].id, true, '']));
    });
  });
  return { url: 'ws' + '://' + '127.0.0.1:' + server.address().port, sockets,
    release: () => { admit = true; for (const done of waiting.splice(0)) done(true); },
    close: async () => { for (const s of server.clients) s.terminate(); await new Promise((r) => server.close(r)); } };
}
// In-band barrier: whatever the client wrote on this socket before answering the ping (or closing) is recorded.
const drained = (record) => new Promise((resolve) => {
  record.socket.once('pong', resolve); record.closed.then(resolve);
  try { record.socket.ping(); } catch { /* already closed */ }
});
// A step of a scenario that has to happen: when it never does, the scaffolding fails by name.
async function r3until(probe, what) {
  for (let turn = 0; turn < 4000; turn += 1) {
    const found = probe();
    if (found) return found;
    await pause();
  }
  throw new Error(`R3 scaffolding: ${what} never happened`);
}
const r3request = (kinds) => (frame) => frame[0] === 'REQ' && JSON.stringify(frame[2].kinds) === JSON.stringify(kinds);
const r3socket = (relay, kinds) => relay.sockets.find((record) => record.frames.some(r3request(kinds)));
const r3published = (records, kind) => records.flatMap((record) => record.frames.filter((frame) => frame[0] === 'EVENT' && frame[1].kind === kind));

async function r3client({ relays, receiveState = null }) {
  const p = ports();
  const latched = () => isArchiveOnly(p.session);
  const h = { p, client: null, journal: [], timers: [], sends: [], events: [], carrier: null, parked: null, stopping: null,
    onSign: null, nextGet: null, nextCall: null, onCall: null };
  h.note = (name) => { h.journal.push({ name, contained: latched() }); };
  h.revoke = (carrier) => { markArchiveOnly(p.session); h.carrier = carrier; };
  // A one-shot hook is taken before it runs, so it can arm its successor.
  const once = (slot, ...args) => { const hook = h[slot]; h[slot] = null; if (hook !== null) hook(...args); };
  const sign = p.identity.sign;
  p.identity.sign = (...args) => { h.note('identity.sign'); once('onSign'); return sign(...args); };
  if (receiveState !== null) Object.assign(p.session, { openCandidate: jest.fn(), isKnownSender: jest.fn(() => true) });
  const arm = (callback, ms) => {
    const timer = { id: h.timers.length + 1, callback, ms, fired: false, clears: 0 };
    h.timers.push(timer);
    h.note(`setTimer:call ${ms}`);
    once('nextCall', timer);
    if (h.onCall !== null) h.onCall(timer);
    return timer.id;
  };
  const clockPort = { now: () => { h.note('now'); return 12000; }, setTimer: arm,
    clearTimer: (id) => { h.note(`clearTimer ${id}`); const timer = h.timers[id - 1]; if (timer !== undefined) timer.clears += 1; } };
  // The socket probe: a pass-through spy that annotates the two-element ["EVENT", <object>] frames, the ones a client sends.
  const send = WebSocket.prototype.send;
  const probe = jest.spyOn(WebSocket.prototype, 'send').mockImplementation(function probed(data, ...rest) {
    let frame = null;
    try { frame = JSON.parse(String(data)); } catch { /* not a relay frame */ }
    if (Array.isArray(frame) && frame.length === 2 && frame[0] === 'EVENT' && frame[1] !== null && typeof frame[1] === 'object') {
      h.sends.push({ kind: frame[1].kind, id: frame[1].id, contained: latched() });
      h.note(`socket.send ${frame[1].kind}`);
    }
    return send.call(this, data, ...rest);
  });
  try {
    const made = createStyxClient({ interfaceVersion: SDK_INTERFACE_VERSION, relays: relays.map((relay) => relay.url),
      ports: receiveState === null ? p : { ...p, receiveState }, clock: clockPort, random: { nextUint32: () => 0 }, delivery });
    if (made.ok !== true) throw new Error(`R3 scaffolding: createStyxClient ${made.code}`);
    h.client = made.value;
    // The client takes a clock of three own data functions; from here on a read of setTimer is told apart from its call.
    Object.defineProperty(clockPort, 'setTimer', { enumerable: true, configurable: true,
      get: () => { h.note('setTimer:get'); once('nextGet'); return arm; } });
    await h.client.onEvent((event) => {
      h.events.push(event);
      h.note(`event ${event.kind === 'DELIVERY_STATE_CHANGED' ? event.state : event.kind === 'CLIENT_STATE_CHANGED' ? event.clientState : event.kind}`);
    });
  } catch (error) {
    probe.mockRestore();
    for (const relay of relays) await relay.close();
    throw error;
  }
  // Fire the first live timer of that delay armed after timer `after`.
  h.fire = (ms, after = 0) => {
    const timer = h.timers.find((candidate) => candidate.id > after && candidate.ms === ms && !candidate.fired && candidate.clears === 0);
    if (timer === undefined) throw new Error(`R3 scaffolding: no ${ms} ms timer to fire`);
    timer.fired = true;
    timer.callback();
    return timer;
  };
  h.flush = async () => { for (let turn = 0; turn < 8; turn += 1) await pause(); };
  // start() with the first `count` relays connected: the connection phase ends when the test fires its timer.
  h.start = async (count = relays.length) => {
    const starting = h.client.start();
    await r3until(() => relays.slice(0, count).every((relay) => r3socket(relay, [4741, 4742]) !== undefined), 'the delivery REQ on the connected relays');
    h.fire(11000);
    const started = await starting;
    if (started.ok !== true || started.value.connectedRelays !== count) throw new Error(`R3 scaffolding: start ${JSON.stringify(started)}`);
  };
  // publishKeyPackage() up to the end of the connection phase of its operation. `supervised` runs when the operation
  // arms its supervision read, the last request to the clock before its publication.
  h.beginKeyPackage = async (supervised = null) => {
    const before = h.timers.length;
    const result = h.client.publishKeyPackage();
    await r3until(() => r3socket(relays[0], [4743]) !== undefined, 'the invitation REQ on relay A');
    if (supervised !== null) h.onCall = (timer) => { if (timer.ms === 1000) { h.onCall = null; supervised(); } };
    const phase = h.fire(11000, before);
    return { result, phase };
  };
  h.item = async (deliveryId) => {
    const got = await h.client.getDelivery({ deliveryId });
    return got.ok === true ? { state: got.value.state, lastCode: got.value.lastCode } : got;
  };
  h.shutdown = () => { if (h.stopping === null) h.stopping = h.client.shutdown(); return h.stopping; };
  h.close = async () => {
    try { for (const relay of relays) relay.release(); await h.shutdown(); }
    finally { probe.mockRestore(); for (const relay of relays) await relay.close(); }
  };
  return h;
}
// What started after the latch: the setTimer calls and the EVENT frames sent.
const r3late = (h) => ({ carrier: h.carrier,
  timers: h.journal.filter((entry) => entry.contained && entry.name.startsWith('setTimer:call')).map((entry) => entry.name),
  sends: h.sends.filter((entry) => entry.contained).map((entry) => entry.kind) });
// After shutdown(): every EVENT frame the client sent, its signatures, and the clears of the handle armed inside the revoking call.
const r3spent = (h) => ({ sends: h.sends.map((entry) => entry.kind), signatures: h.journal.filter((entry) => entry.name === 'identity.sign').length,
  cleared: h.parked === null ? null : h.parked.clears });
// The revocation falls inside the next read of setTimer, or inside its next call, which arms a handle.
const R3_ARMING = {
  getter: { arm: (h) => () => { h.nextGet = () => h.revoke('setTimer:get'); },
    late: { carrier: 'setTimer:get', timers: [], sends: [] }, spent: { sends: [], signatures: 1, cleared: null } },
  call: { arm: (h) => () => { h.nextCall = (timer) => { h.parked = timer; h.revoke('setTimer:call'); }; },
    late: { carrier: 'setTimer:call', timers: [], sends: [] }, spent: { sends: [], signatures: 1, cleared: 1 } },
};

// --- R3.17: the message seam ----------------------------------------------------------------------
// One message. `arm` runs inside identity.sign, so the next read of setTimer is the arming of the publication timeout.
async function r3send(h, arm = null) {
  h.onSign = arm;
  const sent = await h.client.send({ recipient: peer, payload: new Uint8Array([9]) });
  if (sent.ok !== true) throw new Error(`R3 scaffolding: send ${sent.code}`);
  await r3until(() => h.journal.some((entry) => entry.name === 'identity.sign'), 'the signature of the message event');
  await h.flush();
  return sent.value.deliveryId;
}
for (const [id, where, title] of [
  ['17a', 'getter', 'revocation inside the setTimer getter at the arming of the publication timeout: no setTimer call and no socket send after the latch'],
  ['17b', 'call', 'revocation inside the setTimer call at the arming of the publication timeout: no socket send, and the armed handle is cleared once, by shutdown()'],
]) {
  test(`R3.${id} message seam, ${title}; the deadline fails the item with a null code`, async () => {
    const relayA = await recordingRelay();
    const h = await r3client({ relays: [relayA] });
    try {
      await h.start();
      const deliveryId = await r3send(h, R3_ARMING[where].arm(h));
      expect(r3late(h)).toEqual(R3_ARMING[where].late);
      h.fire(30000);   // the deadline of the item
      await h.flush();
      const terminal = h.events.filter((event) => event.kind === 'DELIVERY_STATE_CHANGED' && event.terminal).map(({ state, lastCode }) => ({ state, lastCode }));
      expect({ terminal, item: await h.item(deliveryId), sessionFailed: h.events.some((event) => event.lastCode === 'E_SDK_SESSION_FAILED') })
        .toEqual({ terminal: [{ state: FNA, lastCode: null }], item: { state: FNA, lastCode: null }, sessionFailed: false });
      const before = h.parked === null ? null : h.parked.clears;
      await h.shutdown();
      expect({ before, ...r3spent(h) }).toEqual({ before: where === 'getter' ? null : 0, ...R3_ARMING[where].spent });
    } finally { await h.close(); }
  });
}

test('R3.17c live message seam: exactly one setTimer request of the publication timeout between the signature and the first socket send, no port annotation up to the last send, RELAY_ACCEPTED', async () => {
  const relayA = await recordingRelay({ acceptEvents: true }), relayB = await recordingRelay({ acceptEvents: true });
  const h = await r3client({ relays: [relayA, relayB] });
  try {
    await h.start();
    const deliveryId = await r3send(h);
    await r3until(() => h.events.some((event) => event.state === 'RELAY_ACCEPTED'), 'the acceptance of a relay');
    const names = h.journal.map((entry) => entry.name);
    const signed = names.indexOf('identity.sign'), first = names.indexOf('socket.send 4741'), last = names.lastIndexOf('socket.send 4741');
    expect({ requests: names.slice(signed + 1, first).filter((name) => name.startsWith('setTimer')), upToLastSend: names.slice(first - 1, last + 1),
      latched: h.sends.map((entry) => entry.contained), item: await h.item(deliveryId) })
      .toEqual({ requests: ['setTimer:get', 'setTimer:call 11000'], upToLastSend: ['setTimer:call 11000', 'socket.send 4741', 'socket.send 4741'],
        latched: [false, false], item: { state: 'RELAY_ACCEPTED', lastCode: null } });
  } finally { await h.close(); }
});

test('R3.17d sensitivity: a revocation armed on the second read of setTimer after the signature never fires, and the message is sent with the latch not set', async () => {
  const relayA = await recordingRelay({ acceptEvents: true });
  const h = await r3client({ relays: [relayA] });
  try {
    await h.start();
    const deliveryId = await r3send(h, () => { h.nextGet = () => { h.nextGet = () => h.revoke('setTimer:get'); }; });
    await r3until(() => h.events.some((event) => event.state === 'RELAY_ACCEPTED'), 'the acceptance of the relay');
    expect({ carrier: h.carrier, latched: isArchiveOnly(h.p.session), sends: h.sends.map(({ kind, contained }) => ({ kind, contained })), item: await h.item(deliveryId) })
      .toEqual({ carrier: null, latched: false, sends: [{ kind: 4741, contained: false }], item: { state: 'RELAY_ACCEPTED', lastCode: null } });
  } finally { h.nextGet = null; await h.close(); }
});

test('R3.17e a shutdown() re-entered from the arming of the publication timeout: nothing is sent and the armed handle is cleared once, after the LOST_ON_SHUTDOWN event and before STOPPED', async () => {
  const relayA = await recordingRelay();
  const h = await r3client({ relays: [relayA] });
  try {
    await h.start();
    await r3send(h, () => { h.nextCall = (timer) => { h.parked = timer; h.shutdown(); }; });
    await r3until(() => h.stopping !== null, 'the re-entrant shutdown');
    const stopped = await h.stopping;
    const cleared = `clearTimer ${h.parked.id}`;
    const order = h.journal.map((entry) => entry.name).filter((name) => ['event LOST_ON_SHUTDOWN', cleared, 'event STOPPED'].includes(name));
    expect({ stopped: stopped.ok, armed: h.parked.ms, sends: h.sends.length, order })
      .toEqual({ stopped: true, armed: 11000, sends: 0, order: ['event LOST_ON_SHUTDOWN', cleared, 'event STOPPED'] });
  } finally { await h.close(); }
});

// --- R3.18 and R3.19: the two receipt seams -------------------------------------------------------
// A valid kind-4741 event for this client that asks for a receipt, signed by a fresh sender.
function r3inbound() {
  const secret = schnorr.utils.randomPrivateKey(), sender = bytesToHex(schnorr.getPublicKey(secret));
  const tags = [['p', own], ['v', SDK_WIRE_VERSION], ['n', '1'.repeat(32)], ['r', '1']];
  const content = bytesToBase64(new Uint8Array([1]));
  const id = bytesToHex(sha256(utf8Encode(JSON.stringify([0, sender, 12, 4741, tags, content]))));
  return { id, pubkey: sender, created_at: 12, kind: 4741, tags, content, sig: bytesToHex(schnorr.sign(hexToBytes(id), secret)) };
}
// A receive-state port that loads one receipt obligation; every write succeeds.
async function r3receivePort() {
  const { RECEIVE_SCHEMA, RECEIVE_SCOPE } = await import('../../src/sdk/delivery/receive-state.js');
  const dueId = 'd'.repeat(64);
  const written = (argument) => ({ revision: argument.revision + 1, storedBytes: 100 });
  return { load: () => ({ schema: RECEIVE_SCHEMA, identity: own, scope: RECEIVE_SCOPE, revision: 4, storedBytes: 100, cursors: [], pending: [],
    ready: [], acknowledged: [dueId], receiptsDue: [{ eventId: dueId, sender: peer }], seen: [dueId] }),
  stage: jest.fn(written), commit: jest.fn(written), ack: jest.fn(written), receiptDone: jest.fn(written), commitCursor: jest.fn(written),
  resolve: jest.fn(written) };
}
for (const [id, where] of [['18a', 'getter'], ['18b', 'call']]) {
  test(`R3.${id} best-effort receipt seam, revocation inside the setTimer ${where} at the arming of the publication timeout: the receipt is never sent, shutdown included, and is not signed again`, async () => {
    const relayA = await recordingRelay();
    const h = await r3client({ relays: [relayA] });
    try {
      await h.start();
      h.onSign = R3_ARMING[where].arm(h);
      const record = r3socket(relayA, [4741, 4742]);
      record.socket.send(JSON.stringify(['EVENT', record.frames.find(r3request([4741, 4742]))[1], r3inbound()]));
      await r3until(() => h.carrier !== null, 'the revocation at the arming of the receipt publication');
      await h.flush();
      expect(r3late(h)).toEqual(R3_ARMING[where].late);
      await h.shutdown();
      expect(r3spent(h)).toEqual(R3_ARMING[where].spent);
    } finally { await h.close(); }
  });
}
for (const [id, where] of [['19a', 'getter'], ['19b', 'call']]) {
  test(`R3.${id} durable receipt seam, revocation inside the setTimer ${where} at the arming of the publication timeout: the loaded receipt is never sent, shutdown included, and receiptDone is not called`, async () => {
    const relayA = await recordingRelay();
    const port = await r3receivePort();
    const h = await r3client({ relays: [relayA], receiveState: port });
    try {
      h.onSign = R3_ARMING[where].arm(h);   // the loaded obligation is signed as soon as the client is RUNNING
      await h.start();
      await r3until(() => h.carrier !== null, 'the revocation at the arming of the receipt publication');
      await h.flush();
      expect(r3late(h)).toEqual(R3_ARMING[where].late);
      await h.shutdown();
      expect({ ...r3spent(h), receiptDone: port.receiptDone.mock.calls.length }).toEqual({ ...R3_ARMING[where].spent, receiptDone: 0 });
    } finally { await h.close(); }
  });
}

// --- R3.20 and R3.22: a relay that connects during a live attempt ---------------------------------
// Relay A accepts connections and never answers OK. Relay B holds its handshake until the test releases it, then
// answers OK: its connection opens inside the attempt timeout, which the test never fires.
for (const [id, revoked, title] of [
  ['20a', true, 'a durable receipt written on relay A, then the latch: relay B, connecting within the attempt timeout, is sent nothing'],
  ['20b', false, 'a durable receipt written on relay A, no latch: relay B, connecting within the attempt timeout, receives the same receipt once'],
]) {
  test(`R3.${id} ${title}`, async () => {
    const relayA = await recordingRelay(), relayB = await recordingRelay({ held: true, acceptEvents: true });
    const h = await r3client({ relays: [relayA, relayB], receiveState: await r3receivePort() });
    try {
      await h.start(1);
      const [onA] = await r3until(() => { const seen = r3published(relayA.sockets, 4742); return seen.length > 0 ? seen : null; }, 'the receipt on relay A');
      expect(relayB.sockets).toHaveLength(0);
      if (revoked) h.revoke('test');
      relayB.release();
      const record = await r3until(() => r3socket(relayB, [4741, 4742]), 'the delivery REQ on relay B');
      await drained(record);
      expect({ onB: r3published(relayB.sockets, 4742), late: h.sends.filter((entry) => entry.contained).length, sent: h.sends.length })
        .toEqual(revoked ? { onB: [], late: 0, sent: 1 } : { onB: [onA], late: 0, sent: 2 });
    } finally { await h.close(); }
  });
}

// --- R3.21: the invitation publication ------------------------------------------------------------
for (const [id, where] of [['21a', 'getter'], ['21b', 'call']]) {
  test(`R3.${id} publishKeyPackage in progress, revocation inside the setTimer ${where} at the arming of the publication timeout: nothing is sent and the result is E_SDK_SESSION_FAILED`, async () => {
    const relayA = await recordingRelay();
    const h = await r3client({ relays: [relayA] });
    try {
      await h.start();
      const operation = await h.beginKeyPackage(R3_ARMING[where].arm(h));
      const result = await operation.result;
      expect(r3late(h)).toEqual(R3_ARMING[where].late);
      expect(result).toEqual(R3_REFUSED);
      await h.shutdown();
      expect(r3spent(h)).toEqual(R3_ARMING[where].spent);
    } finally { await h.close(); }
  });
}

test('R3.21c live publishKeyPackage: its setTimer requests of perRelayTimeoutMs are the connection phase, the publication timeout and the wait; the event is sent with the latch not set; success', async () => {
  const relayA = await recordingRelay({ acceptEvents: true });
  const h = await r3client({ relays: [relayA] });
  try {
    await h.start();
    const from = h.journal.length;
    const operation = await h.beginKeyPackage();
    const result = await operation.result;
    expect({ requests: h.journal.slice(from).filter((entry) => entry.name === 'setTimer:call 11000').length,
      sends: h.sends.map(({ kind, contained }) => ({ kind, contained })) }).toEqual({ requests: 3, sends: [{ kind: 4743, contained: false }] });
    expect(result).toEqual({ ok: true, value: { keyPackageEventId: h.sends[0].id, acceptedRelays: [0] } });
  } finally { await h.close(); }
});

for (const [id, revoked, title] of [
  ['22', true, 'an invitation event published on relay A, then the latch: relay B, connecting during the wait, is sent nothing and the result is E_SDK_SESSION_FAILED'],
  ['22b', false, 'a live invitation event published on relay A reaches relay B once when it connects during the wait, and that only acceptance gives the result'],
]) {
  test(`R3.${id} ${title}`, async () => {
    const relayA = await recordingRelay(), relayB = await recordingRelay({ held: true, acceptEvents: true });
    const h = await r3client({ relays: [relayA, relayB] });
    try {
      await h.start(1);                                // step 1: B is still connecting and does not count
      const operation = await h.beginKeyPackage();     // step 2: from here on the test fires no timer
      const [onA] = await r3until(() => { const seen = r3published(relayA.sockets, 4743); return seen.length > 0 ? seen : null; }, 'the invitation event on relay A');
      expect(relayB.sockets).toHaveLength(0);          // step 3
      if (revoked) h.revoke('test');                   // step 4
      relayB.release();                                // step 5
      const record = await r3until(() => r3socket(relayB, [4743]), 'the invitation REQ on relay B');
      await drained(record);
      expect(r3published([record], 4743)).toEqual(revoked ? [] : [onA]);
      const result = await operation.result;
      await record.closed;
      const late = h.sends.filter((entry) => entry.contained).length;
      if (revoked) {
        expect({ result, onB: r3published(relayB.sockets, 4743), late }).toEqual({ result: R3_REFUSED, onB: [], late: 0 });
      } else {
        const armed = h.timers.filter((timer) => timer.id > operation.phase.id && timer.ms === 11000);
        expect({ result, frozen: result.ok === true && Object.isFrozen(result.value.acceptedRelays), cleared: armed.map((timer) => timer.clears > 0),
          fired: h.timers.filter((timer) => timer.fired).length, onB: r3published(relayB.sockets, 4743), late, sent: h.sends.length })
          .toEqual({ result: { ok: true, value: { keyPackageEventId: onA[1].id, acceptedRelays: [1] } }, frozen: true, cleared: [true, true], fired: 2,
            onB: [onA], late: 0, sent: 2 });
      }
    } finally { await h.close(); }
  });
}
