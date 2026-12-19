import { beforeAll, afterAll, expect, test, jest } from '@jest/globals';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { isArchiveOnly, linkContainment } from '../../src/crypto/mls/archive-only.js';
import { MlsEngine } from '../../src/crypto/mls/mls-engine.js';
import * as store from '../../reference/receive-state/store.js';

// Oracle ledger of the revocation tests below. Every probe notes the start and the end of an effect
// together with the containment sample of the receiver at that instant, so an effect that began
// before the latch and one that began after it are told apart. The probes use no vendored-glue
// import: the store functions are delegating wrappers, fresh constructions are seen where the glue
// registers the new object for finalisation, and the draws at the platform primitive.
const EFFECTS = ['createDirectory', 'writeSnapshot', 'provider', 'identity', 'draw'];
const NONE = Object.fromEntries(EFFECTS.map((effect) => [effect, 0]));
const FAILED = { code: 'E_SDK_RECEIVE_STATE_FAILED' };
let probe = null;

async function observed(effect, start) {
  const ledger = probe;
  if (ledger === null) return start();
  const entry = ledger.begin(effect);
  try {
    const running = start();
    ledger.reach(effect); // an armed seam revokes while the effect is in flight
    return await running;
  } finally { ledger.end(entry); }
}

jest.unstable_mockModule('../../reference/receive-state/store.js', () => ({
  ...store,
  createDirectory: (...args) => observed('createDirectory', () => store.createDirectory(...args)),
  writeSnapshot: (...args) => observed('writeSnapshot', () => store.writeSnapshot(...args)),
}));
const { SNAPSHOT_NAME } = await import('../../reference/receive-state/index.js');
const { SCOPE, initWasm, tempRoot, removeTempRoots, party, loaded, invite, opId, eventId, text } = await import('./helpers.js');

function observe(receiver) {
  let seq = 0, latchSeq = null, restoring = 0;
  const entries = [], armed = new Map(), reached = [];
  const sample = () => isArchiveOnly(receiver.session);
  const begin = (effect) => {
    seq += 1;
    const entry = { effect, start: seq, startedContained: sample(), endedContained: null };
    entries.push(entry);
    return entry;
  };
  const end = (entry) => { seq += 1; entry.endedContained = sample(); };
  // A construction or a draw inside MlsEngine.restore validates an archive: it is not fresh authority.
  const instant = (effect) => end(begin(restoring > 0 ? `archive:${effect}` : effect));
  const reach = (seam) => {
    const hook = armed.get(seam);
    if (hook === undefined) return;
    armed.delete(seam);
    reached.push(seam);
    hook();
  };
  const count = (select) => Object.fromEntries(EFFECTS.map((effect) => [effect,
    entries.filter((entry) => entry.effect === effect && select(entry)).length]));
  const register = FinalizationRegistry.prototype.register;
  const draw = globalThis.crypto.getRandomValues;
  const restoreEngine = MlsEngine.restore;
  const init = MlsEngine.initWasm;
  const spies = [
    jest.spyOn(FinalizationRegistry.prototype, 'register').mockImplementation(function (target, ...rest) {
      const name = Object.getPrototypeOf(target)?.constructor?.name;
      if (name === 'Provider') instant('provider');
      if (name === 'Identity') instant('identity');
      return register.call(this, target, ...rest);
    }),
    jest.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation((...args) => {
      instant('draw');
      return draw.apply(globalThis.crypto, args);
    }),
    jest.spyOn(MlsEngine, 'restore').mockImplementation(async (...args) => {
      restoring += 1;
      try { return await restoreEngine.apply(MlsEngine, args); } finally { restoring -= 1; }
    }),
    jest.spyOn(MlsEngine, 'initWasm').mockImplementation((...args) => {
      const ready = init.apply(MlsEngine, args);
      reach(args.length === 0 ? 'initWasm()' : 'initWasm(bytes)');
      return ready;
    }),
  ];
  const ledger = {
    begin, end, reach,
    /** Arm `hook` to run once, when the named seam is reached. */
    arm: (seam, hook) => { armed.set(seam, hook); },
    /** Called by the test right after it revoked: fixes the latch position and samples the source. */
    latch: () => { seq += 1; latchSeq = seq; return sample(); },
    startedBefore: () => count((entry) => !entry.startedContained),
    completedAfter: () => count((entry) => !entry.startedContained && entry.endedContained === true),
    startedAfter: () => count((entry) => entry.startedContained),
    archive: () => entries.filter((entry) => entry.effect.startsWith('archive:')).length,
    reached: () => reached.slice(),
    /** Every sample agrees with the position of the latch: nothing else contained the receiver. */
    coherent: () => entries.every((entry) => entry.startedContained === (latchSeq !== null && entry.start > latchSeq)),
    restore: () => { for (const spy of spies) spy.mockRestore(); probe = null; },
  };
  probe = ledger;
  return ledger;
}

// The control without which a zero count would prove nothing: a legitimate first create load is
// seen by every probe, and none of its effects is attributed to a latch.
function expectLiveCreate(ledger) {
  const seen = ledger.startedBefore();
  expect({ createDirectory: seen.createDirectory, writeSnapshot: seen.writeSnapshot }).toEqual({ createDirectory: 1, writeSnapshot: 1 });
  expect(seen.provider).toBeGreaterThanOrEqual(1);
  expect(seen.identity).toBeGreaterThanOrEqual(1);
  expect(seen.draw).toBeGreaterThanOrEqual(1);
  expect(ledger.completedAfter()).toEqual(NONE);
  expect(ledger.startedAfter()).toEqual(NONE);
  expect(ledger.coherent()).toBe(true);
}

beforeAll(initWasm); afterAll(removeTempRoots);
const denied = expect.objectContaining({ code: 'RECOVERY_REQUIRED' });

test('first create retains live authority; reopening preserves archive plaintext, pending and receipts without writes or crypto', async () => {
  const root = tempRoot(), alice = party(root, 'alice'), bob = party(root, 'bob');
  const a = alice.instance(), b = bob.instance();
  await loaded(a, alice.identity); await loaded(b, bob.identity);
  expect(isArchiveOnly(b.session)).toBe(false);
  await invite(alice, a, bob, b);
  const ciphertext = (await a.session.seal({ recipient: bob.identity, plaintext: text('archived') })).ciphertext;
  const id = eventId();
  const staged = await b.receiveState.stage({ operationId: opId(), revision: 0, event: { eventId: id, sender: alice.identity, ciphertext, receiptRequested: true } });
  const opened = await b.session.openCandidate({ sender: alice.identity, ciphertext });
  expect(opened.receiveOutcome).toBe('application');
  const committed = await b.receiveState.commit({ operationId: opId(), revision: staged.revision, eventId: id, ticket: opened.ticket,
    result: { type: 'application', sender: alice.identity, payload: opened.plaintext, receiptDue: true } });
  expect(committed.revision).toBe(2);
  const next = (await a.session.seal({ recipient: bob.identity, plaintext: text('pending') })).ciphertext;
  const pendingId = eventId();
  await b.receiveState.stage({ operationId: opId(), revision: 2, event: { eventId: pendingId, sender: alice.identity, ciphertext: next, receiptRequested: true } });
  const bytes = readFileSync(join(bob.directory, SNAPSHOT_NAME));
  const reopened = bob.instance();
  expect(isArchiveOnly(reopened.session)).toBe(true);
  expect(isArchiveOnly(reopened.receiveState)).toBe(true);
  const snapshot = await loaded(reopened, bob.identity);
  expect(snapshot.ready[0].payload).toEqual(text('archived'));
  expect(snapshot.pending.map((e) => e.eventId)).toEqual([pendingId]);
  expect(snapshot.receiptsDue.map((e) => e.eventId)).toEqual([id]);
  const getter = jest.fn(() => { throw Error('payload read'); });
  const input = new Proxy({}, { get: getter });
  const rng = jest.spyOn(globalThis.crypto, 'getRandomValues');
  try {
    for (const name of ['seal', 'createKeyPackage', 'startSession', 'joinSession', 'openCandidate']) {
      await expect(reopened.session[name](input)).rejects.toThrow(denied);
    }
    for (const name of ['stage', 'commit', 'ack', 'receiptDone', 'commitCursor']) {
      expect(await reopened.receiveState[name](input)).toEqual({ code: 'E_SDK_RECEIVE_STATE_FAILED' });
    }
    expect(reopened.inspect().engine).toBeUndefined();
    expect(reopened.inspect().mlsState).toBeInstanceOf(Uint8Array);
    expect(reopened.inspect().writes).toBe(0);
    expect(readFileSync(join(bob.directory, SNAPSHOT_NAME))).toEqual(bytes);
    expect(getter).not.toHaveBeenCalled(); expect(rng).not.toHaveBeenCalled();
  } finally { rng.mockRestore(); }
});

test('repeated load revokes both ports and previously linked wrappers before reading arguments', async () => {
  const p = party(tempRoot(), 'repeat'), r = p.instance();
  const wrapper = linkContainment({}, r.session);
  await loaded(r, p.identity);
  expect(isArchiveOnly(wrapper)).toBe(false);
  const pending = r.receiveState.load({ identity: p.identity, scope: SCOPE });
  expect(isArchiveOnly(wrapper)).toBe(true);
  expect(isArchiveOnly(r.receiveState)).toBe(true);
  await pending;
  await expect(r.session.createKeyPackage()).rejects.toThrow(denied);
});

test('concurrent first and repeated load deny fresh directory Provider Identity and RNG after synchronous containment', async () => {
  const live = party(tempRoot(), 'live-load'), l = live.instance();
  const control = observe(l);
  try {
    expect((await l.receiveState.load({ identity: live.identity, scope: SCOPE })).code).toBeUndefined();
  } finally { control.restore(); }
  expect(isArchiveOnly(l.session)).toBe(false);
  expectLiveCreate(control);

  const p = party(tempRoot(), 'concurrent-load'), r = p.instance();
  const wrappers = [linkContainment({}, r.session), linkContainment({}, r.receiveState)];
  const ledger = observe(r);
  let outcomes;
  try {
    const first = r.receiveState.load({ identity: p.identity, scope: SCOPE });
    expect(isArchiveOnly(r.session)).toBe(false);
    const repeated = r.receiveState.load({ identity: p.identity, scope: SCOPE }); // revokes synchronously
    expect(ledger.latch()).toBe(true);
    expect([r.session, r.receiveState, ...wrappers].every(isArchiveOnly)).toBe(true);
    outcomes = await Promise.all([first, repeated]);
  } finally { ledger.restore(); }
  // Safety (INV-3): no effect of the fresh-authority set starts once the receiver is contained.
  expect(ledger.startedAfter()).toEqual(NONE);
  // Outcome.
  expect(outcomes).toEqual([FAILED, FAILED]);
  expect(r.inspect().writes).toBe(0);
  expect(existsSync(p.directory)).toBe(false);
  // Witness: both loads were still queued when the latch was set.
  expect(ledger.startedBefore()).toEqual(NONE);
  expect(ledger.coherent()).toBe(true);
});

test('revocation during WASM initialisation or directory creation stops a queued fresh create before the next effect', async () => {
  const scenario = async (name, seam, deferred) => {
    const p = party(tempRoot(), name), r = p.instance();
    const ledger = observe(r);
    try {
      let repeated = null, latched = null;
      const revoke = () => {
        repeated = r.receiveState.load({ identity: p.identity, scope: SCOPE }); // revokes synchronously
        latched = ledger.latch();
      };
      if (seam !== null) ledger.arm(seam, deferred ? () => queueMicrotask(revoke) : revoke);
      const first = await r.receiveState.load({ identity: p.identity, scope: SCOPE });
      return { p, r, ledger, latched, outcomes: [first, await repeated] };
    } finally { ledger.restore(); }
  };

  const live = await scenario('live-create', null, false);
  expect(live.outcomes[0].code).toBeUndefined();
  expect(live.outcomes[1]).toBeNull();
  expect(isArchiveOnly(live.r.session)).toBe(false);
  expectLiveCreate(live.ledger);

  // The latch lands in a microtask while loadUnit awaits wasm(), and while createDirectory is in flight.
  const wasm = await scenario('wasm-revoke', 'initWasm(bytes)', true);
  const directory = await scenario('directory-revoke', 'createDirectory', false);
  expect({ wasm: wasm.latched, directory: directory.latched }).toEqual({ wasm: true, directory: true });
  // Safety (INV-3): no effect of the fresh-authority set starts once the receiver is contained.
  expect({ wasm: wasm.ledger.startedAfter(), directory: directory.ledger.startedAfter() }).toEqual({ wasm: NONE, directory: NONE });
  // Outcome: both loads fail, nothing is written; an empty directory created before the latch stays.
  expect({ wasm: wasm.outcomes, directory: directory.outcomes }).toEqual({ wasm: [FAILED, FAILED], directory: [FAILED, FAILED] });
  expect({ wasm: wasm.r.inspect().writes, directory: directory.r.inspect().writes }).toEqual({ wasm: 0, directory: 0 });
  expect(existsSync(wasm.p.directory)).toBe(false);
  expect(existsSync(directory.p.directory)).toBe(true);
  expect(existsSync(join(directory.p.directory, SNAPSHOT_NAME))).toBe(false);
  // Witness: the seam carried the revocation; the directory creation began before it and ended after.
  expect({ wasm: wasm.ledger.reached(), directory: directory.ledger.reached() }).toEqual({ wasm: ['initWasm(bytes)'], directory: ['createDirectory'] });
  expect(wasm.ledger.startedBefore()).toEqual(NONE);
  expect(directory.ledger.startedBefore()).toEqual({ ...NONE, createDirectory: 1 });
  expect(directory.ledger.completedAfter()).toEqual({ ...NONE, createDirectory: 1 });
  expect({ wasm: wasm.ledger.coherent(), directory: directory.ledger.coherent() }).toEqual({ wasm: true, directory: true });
});

test('startSession rechecks its source inside the fresh factory after initWasm before Provider Identity or RNG', async () => {
  const peer = await MlsEngine.create({ name: 'c'.repeat(64) });
  const keyPackage = peer.keyPackageBytes();
  const scenario = async (name, revoked) => {
    const p = party(tempRoot(), name), r = p.instance();
    await loaded(r, p.identity);
    const wrappers = [linkContainment({}, r.session), linkContainment({}, r.receiveState)];
    const before = { snapshot: readFileSync(join(p.directory, SNAPSHOT_NAME)), writes: r.inspect().writes };
    const ledger = observe(r);
    try {
      let repeated = null, latched = null;
      if (revoked) {
        ledger.arm('initWasm()', () => queueMicrotask(() => {
          repeated = r.receiveState.load({ identity: p.identity, scope: SCOPE }); // revokes synchronously
          latched = ledger.latch() && [r.session, r.receiveState, ...wrappers].every(isArchiveOnly);
        }));
      }
      const [started] = await Promise.allSettled([r.session.startSession({ peer: peer.name, keyPackage })]);
      return { p, r, ledger, latched, started, archive: await repeated, before };
    } finally { ledger.restore(); }
  };

  // Control: a live startSession builds its throwaway engine, and the probes see it.
  const live = await scenario('live-start', false);
  expect(live.started.status).toBe('fulfilled');
  expect(live.started.value.welcome).toBeInstanceOf(Uint8Array);
  expect(isArchiveOnly(live.r.session)).toBe(false);
  const seen = live.ledger.startedBefore();
  expect({ createDirectory: seen.createDirectory, writeSnapshot: seen.writeSnapshot }).toEqual({ createDirectory: 0, writeSnapshot: 1 });
  expect(seen.provider).toBeGreaterThanOrEqual(1);
  expect(seen.identity).toBeGreaterThanOrEqual(1);
  expect(seen.draw).toBeGreaterThanOrEqual(1);
  expect(live.ledger.startedAfter()).toEqual(NONE);
  expect(live.r.inspect().writes).toBe(live.before.writes + 1);

  // The latch lands in a microtask while the factory awaits initWasm.
  const revoked = await scenario('factory-start', true);
  expect(revoked.latched).toBe(true);
  // Safety (INV-1): no fresh Provider, Identity or draw starts once the source is contained.
  expect(revoked.ledger.startedAfter()).toEqual(NONE);
  // Outcome: the call is refused, the repeated load still reads the archive, nothing is written.
  expect(revoked.started).toMatchObject({ status: 'rejected', reason: { code: 'RECOVERY_REQUIRED' } });
  expect(revoked.archive.code).toBeUndefined();
  expect(revoked.archive.schema).toBeDefined();
  expect(revoked.r.inspect().writes).toBe(revoked.before.writes);
  expect(readFileSync(join(revoked.p.directory, SNAPSHOT_NAME))).toEqual(revoked.before.snapshot);
  // Witness: the factory seam carried the revocation; the archive validation that followed is seen apart.
  expect(revoked.ledger.reached()).toEqual(['initWasm()']);
  expect(revoked.ledger.startedBefore()).toEqual(NONE);
  expect(revoked.ledger.archive()).toBeGreaterThan(0);
  expect(revoked.ledger.coherent()).toBe(true);
});

test('first create load rechecks its source inside the fresh factory after initWasm before Provider Identity or RNG', async () => {
  const scenario = async (name, revoked) => {
    const p = party(tempRoot(), name), r = p.instance();
    const ledger = observe(r);
    try {
      let repeated = null, latched = null;
      if (revoked) {
        // Armed on the call without arguments: the one the factory makes, not the adapter's own.
        ledger.arm('initWasm()', () => queueMicrotask(() => {
          repeated = r.receiveState.load({ identity: p.identity, scope: SCOPE }); // revokes synchronously
          latched = ledger.latch();
        }));
      }
      const first = await r.receiveState.load({ identity: p.identity, scope: SCOPE });
      return { p, r, ledger, latched, outcomes: [first, await repeated] };
    } finally { ledger.restore(); }
  };

  const live = await scenario('live-factory', false);
  expect(live.outcomes[0].code).toBeUndefined();
  expect(isArchiveOnly(live.r.session)).toBe(false);
  expectLiveCreate(live.ledger);

  // The latch lands in a microtask while the factory of the first load awaits initWasm.
  const revoked = await scenario('factory-load', true);
  expect(revoked.latched).toBe(true);
  // Safety (INV-1, INV-3): no fresh Provider, Identity, draw or write starts once the source is contained.
  expect(revoked.ledger.startedAfter()).toEqual(NONE);
  // Outcome: both loads fail and no snapshot exists.
  expect(revoked.outcomes).toEqual([FAILED, FAILED]);
  expect(revoked.r.inspect().writes).toBe(0);
  expect(existsSync(join(revoked.p.directory, SNAPSHOT_NAME))).toBe(false);
  // Witness: the factory seam carried the revocation, after the directory had been created.
  expect(revoked.ledger.reached()).toEqual(['initWasm()']);
  expect(revoked.ledger.startedBefore()).toEqual({ ...NONE, createDirectory: 1 });
  expect(revoked.ledger.completedAfter()).toEqual(NONE);
  expect(revoked.ledger.coherent()).toBe(true);
});
