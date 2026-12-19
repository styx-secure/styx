import { beforeAll, expect, test, jest } from '@jest/globals';
import { readFileSync } from 'node:fs';
import { MlsEngine } from '../../src/crypto/mls/mls-engine.js';
import { Group, Identity } from '../../vendor/openmls-wasm/openmls_wasm.js';

beforeAll(async () => MlsEngine.initWasm({ wasmBytes: readFileSync(new URL('../../vendor/openmls-wasm/openmls_wasm_bg.wasm', import.meta.url)) }));

test('generic restore denies KeyPackage before payload or crypto effects, including current orderly state', async () => {
  const live = await MlsEngine.create({ name: 'g3-regression' });
  const restored = await MlsEngine.restore({ name: live.name, stateBytes: live.serializeState(), identityPubKey: live.identityPublicKey() });
  const kp = jest.spyOn(Identity.prototype, 'key_package');
  const create = jest.spyOn(Group, 'create_new');
  try {
    expect(() => restored.keyPackageBytes()).toThrow(expect.objectContaining({ code: 'RECOVERY_REQUIRED' }));
    expect(kp).not.toHaveBeenCalled();
    expect(create).not.toHaveBeenCalled();
  } finally { kp.mockRestore(); create.mockRestore(); }
});

const enc = (s) => new TextEncoder().encode(s);
const refused = expect.objectContaining({ code: 'RECOVERY_REQUIRED' });
const policy = await import('../../src/crypto/mls/archive-only.js');
const { MlsSession } = await import('../../src/crypto/mls/mls-session.js');
const { Provider } = await import('../../vendor/openmls-wasm/openmls_wasm.js');

async function pair() {
  const a = await MlsEngine.create({ name: 'g3-a' });
  const b = await MlsEngine.create({ name: 'g3-b' });
  const started = a.startSession('b', b.keyPackageBytes(), { expectedPeer: b.name });
  b.joinSession('a', started.welcome, started.ratchetTree, { expectedPeer: a.name, groupId: started.groupId });
  return { a, b, ...started };
}
const archive = (engine) => MlsEngine.restore({ name: engine.name, stateBytes: engine.serializeState(), identityPubKey: engine.identityPublicKey() });
function effects() {
  const spies = [
    [Identity.prototype, 'key_package'], [Group, 'create_new'], [Group, 'join'],
    [Group.prototype, 'create_message'], [Group.prototype, 'propose_and_commit_add'],
    [Group.prototype, 'merge_pending_commit'], [Group.prototype, 'process_message'],
    [Group.prototype, 'export_key'], [Provider.prototype, 'restore_state'],
    [globalThis.crypto, 'getRandomValues'],
  ].map(([holder, method]) => jest.spyOn(holder, method));
  return { zero: () => spies.every((spy) => spy.mock.calls.length === 0), restore: () => spies.forEach((spy) => spy.mockRestore()) };
}
function denial(call, measured) {
  try { call(); } catch (error) { return error.code === 'RECOVERY_REQUIRED' && measured.zero(); }
  return false;
}

test('registry is monotonic, dynamic, cycle-safe and reads no capability properties', () => {
  const getter = jest.fn(() => { throw Error('property read'); });
  const source = new Proxy({}, { get: getter, getPrototypeOf: getter });
  const middle = {}, wrapper = {};
  policy.linkContainment(wrapper, middle);
  policy.linkContainment(middle, source);
  policy.linkContainment(source, wrapper);
  expect(policy.isArchiveOnly(wrapper)).toBe(false);
  policy.markArchiveOnly(source);
  expect(policy.isArchiveOnly(wrapper)).toBe(true);
  expect(() => policy.assertEmissionAllowed(wrapper)).toThrow(refused);
  expect(getter).not.toHaveBeenCalled();
  expect(Object.keys(policy).sort()).toEqual(['RecoveryRequiredError', 'assertEmissionAllowed', 'isArchiveOnly', 'linkContainment', 'markArchiveOnly']);
});

test('archive facades expose copied checked metadata and no raw or underscore handles', async () => {
  const { a, b, groupId } = await pair();
  const saved = a.serializeState();
  const idpk = a.identityPublicKey();
  const restored = await MlsEngine.restore({ name: a.name, stateBytes: saved, identityPubKey: idpk });
  const session = restored.loadSession('b', groupId, { expectedPeer: b.name });
  expect(Object.isFrozen(restored)).toBe(true);
  expect(Object.isFrozen(session)).toBe(true);
  expect(Object.getPrototypeOf(restored)).toBeNull();
  expect(Object.getPrototypeOf(session)).toBeNull();
  for (const facade of [restored, session]) {
    expect(policy.isArchiveOnly(facade)).toBe(true);
    expect(Reflect.ownKeys(facade).some((key) => String(key).startsWith('_'))).toBe(false);
    for (const key of ['_engine', '_group', '_provider', '_identity', '_sessions']) expect(facade[key]).toBeUndefined();
  }
  expect(restored.peerIdentity('b')).toBe(b.name);
  expect(session.peer).toBe(b.name);
  const ids = session.memberIdentities(); ids.length = 0;
  expect(session.memberIdentities().sort()).toEqual([a.name, b.name].sort());
  expect(session.isOneToOne()).toBe(true);
  const bytes = restored.serializeState(); bytes.fill(0);
  const publicKey = restored.identityPublicKey(); publicKey.fill(0);
  expect(restored.serializeState()).toEqual(saved);
  expect(restored.identityPublicKey()).toEqual(idpk);
  saved.fill(0); idpk.fill(0);
  expect(restored.serializeState().some((v) => v !== 0)).toBe(true);
  expect(() => restored.loadSession('other', groupId, { expectedPeer: b.name })).toThrow(/already/);
  expect(() => restored.loadSession('b', groupId)).toThrow(/already/);
});

test('restore denial matrix refuses raw handles, direct prototypes, replacement provider, decrypt/export and old Welcome before effects or getters', async () => {
  const { a, b, groupId } = await pair();
  const restored = await archive(a);
  const session = restored.loadSession('b', groupId, { expectedPeer: b.name });
  const old = await MlsEngine.create({ name: 'g3-old-kp' });
  const kp = old.keyPackageBytes();
  const oldArchive = await archive(old);
  const invitation = b.startSession('old', kp, { expectedPeer: old.name });
  const getter = jest.fn(() => { throw Error('input read'); });
  const hostile = new Proxy({}, { get: getter, ownKeys: getter });
  const measured = effects();
  try {
    const calls = [
      () => restored.keyPackageBytes(), () => restored.startSession('x', hostile, hostile),
      () => restored.joinSession('x', hostile, hostile, hostile),
      () => restored.validateWelcome('x', hostile, hostile, hostile), () => restored.previewApplication(hostile),
      () => restored.provider, () => restored.identity,
      () => session.encrypt(hostile), () => session.decrypt(hostile), () => session.exportSecret(hostile, hostile, hostile),
      () => oldArchive.joinSession('b', invitation.welcome, invitation.ratchetTree),
      () => Group.create_new(restored.provider, restored.identity, 'escape'),
      () => Group.prototype.propose_and_commit_add.call(session, restored.provider, restored.identity, hostile),
      () => Group.prototype.merge_pending_commit.call(session, restored.provider),
      () => Provider.prototype.restore_state.call(restored.provider, hostile),
    ];
    for (const call of calls) expect(denial(call, measured)).toBe(true);
    for (const [name, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(MlsEngine.prototype))) {
      if (name === 'constructor') continue;
      const method = descriptor.value ?? descriptor.get;
      expect(denial(() => method.call(restored, hostile, hostile, hostile, hostile), measured)).toBe(true);
    }
    for (const [name, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(MlsSession.prototype))) {
      if (name === 'constructor') continue;
      const method = descriptor.value ?? descriptor.get;
      expect(denial(() => method.call(session, hostile, hostile, hostile), measured)).toBe(true);
    }
    expect(getter).not.toHaveBeenCalled();
    expect(measured.zero()).toBe(true);
  } finally { measured.restore(); }
});

test('revoking a live engine also revokes previously returned sessions before effects', async () => {
  const { a, session } = await pair();
  policy.markArchiveOnly(a);
  const measured = effects();
  try {
    expect(policy.isArchiveOnly(session)).toBe(true);
    expect(denial(() => session.encrypt(enc('denied')), measured)).toBe(true);
    expect(denial(() => a.keyPackageBytes(), measured)).toBe(true);
  } finally { measured.restore(); }
});

test('confined live validation and preview return only data, preserve live traffic, and reject supplied state', async () => {
  const a = await MlsEngine.create({ name: 'g3-a' });
  const b = await MlsEngine.create({ name: 'g3-b' });
  const started = a.startSession('b', b.keyPackageBytes(), { expectedPeer: b.name });
  const before = b.serializeState();
  expect(b.validateWelcome('a', started.welcome, started.ratchetTree, { expectedPeer: a.name, groupId: started.groupId })).toBe(true);
  expect(b.session('a')).toBeUndefined();
  // Hash-map serialization order is unspecified; validation must leave the
  // actual provider untouched, rather than replace it with its private copy.
  expect(b.serializeState()).toEqual(before);
  expect(() => b.validateWelcome('a', started.welcome, started.ratchetTree, { expectedPeer: 'wrong' })).toThrow();
  expect(() => b.validateWelcome('a', started.welcome, started.ratchetTree, { stateBytes: before })).toThrow();
  b.joinSession('a', started.welcome, started.ratchetTree, { expectedPeer: a.name, groupId: started.groupId });
  const ciphertext = a.session('b').encrypt(enc('live preview'));
  const request = { sender: a.name, groupId: started.groupId, ciphertext, bindingLabel: 'g3-binding', bindingValue: null, bindingLength: 32 };
  const preview = b.previewApplication(request);
  expect(Object.keys(preview).sort()).toEqual(['groupId', 'plaintext', 'stateBytes']);
  expect(preview.groupId).toBe(started.groupId);
  expect(preview.plaintext).toEqual(enc('live preview'));
  expect(preview.stateBytes).toBeInstanceOf(Uint8Array);
  expect(() => b.previewApplication({ ...request, stateBytes: before })).toThrow();
  expect(() => b.previewApplication({ ...request, groupId: 'wrong' })).toThrow();
  expect(() => b.previewApplication({ ...request, bindingValue: new Uint8Array(32) })).toThrow();
  const value = b.session('a').exportSecret('g3-binding', enc(a.name), 32);
  expect(b.previewApplication({ ...request, bindingValue: value }).plaintext).toEqual(preview.plaintext);
  expect(b.session('a').decrypt(ciphertext).plaintext).toEqual(preview.plaintext);
  expect(a.session('b').decrypt(b.session('a').encrypt(enc('reply'))).plaintext).toEqual(enc('reply'));
});

test('raw imports and a deliberately late fence fail the denial-plus-zero-effects oracle on this WASM', async () => {
  const { a, groupId } = await pair();
  const bytes = a.serializeState(), key = a.identityPublicKey();
  const p = new Provider(); p.restore_state(bytes);
  const i = Identity.load(p, a.name, key);
  const g = Group.load(p, groupId);
  const replacement = new Provider(); replacement.restore_state(bytes);
  const replacementGroup = Group.load(replacement, groupId);
  const revoked = policy.markArchiveOnly({});
  const measured = effects();
  try {
    expect(g.create_message(p, i, enc('raw bypass'))).toBeInstanceOf(Uint8Array);
    expect(replacementGroup.create_message(replacement, i, enc('replacement bypass'))).toBeInstanceOf(Uint8Array);
    expect(denial(() => { g.create_message(p, i, enc('late fence')); policy.assertEmissionAllowed(revoked); }, measured)).toBe(false);
    expect(measured.zero()).toBe(false);
  } finally { measured.restore(); g.free(); replacementGroup.free(); i.free(); p.free(); replacement.free(); }
});

test('old KeyPackage and Welcome cannot resurrect a persisted join authority before Group.join or RNG', async () => {
  const invitee = await MlsEngine.create({ name: 'old-welcome-invitee' });
  const kp = invitee.keyPackageBytes();
  const restored = await archive(invitee);
  const inviter = await MlsEngine.create({ name: 'old-welcome-inviter' });
  const welcome = inviter.startSession('invitee', kp);
  const measured = effects();
  try {
    expect(denial(() => restored.joinSession('inviter', welcome.welcome, welcome.ratchetTree), measured)).toBe(true);
    expect(measured.zero()).toBe(true);
  } finally { measured.restore(); }
});

test('fresh factory refuses a revoked containment source before Provider, Identity or RNG and links the new engine to it', async () => {
  const ZERO = { provider: 0, identity: 0, draw: 0 };
  // One create under the probes. A construction is seen where the glue registers the new object for
  // finalisation and a draw at the platform primitive, each with the containment sample of `source`.
  const attempt = async (source, options, during = () => undefined) => {
    const seen = [];
    const note = (effect) => { seen.push({ effect, contained: policy.isArchiveOnly(source) }); };
    const register = FinalizationRegistry.prototype.register;
    const draw = globalThis.crypto.getRandomValues;
    const init = MlsEngine.initWasm;
    const spies = [
      jest.spyOn(FinalizationRegistry.prototype, 'register').mockImplementation(function (target, ...rest) {
        if (target instanceof Provider) note('provider');
        if (target instanceof Identity) note('identity');
        return register.call(this, target, ...rest);
      }),
      jest.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation((...args) => {
        note('draw');
        return draw.apply(globalThis.crypto, args);
      }),
      jest.spyOn(MlsEngine, 'initWasm').mockImplementation((...args) => {
        const ready = init.apply(MlsEngine, args);
        during();
        return ready;
      }),
    ];
    const count = (contained) => Object.fromEntries(Object.keys(ZERO).map((effect) => [effect,
      seen.filter((entry) => entry.effect === effect && entry.contained === contained).length]));
    try {
      const [settled] = await Promise.allSettled([MlsEngine.create(options)]);
      return { settled, startedBefore: count(false), startedAfter: count(true) };
    } finally { spies.forEach((spy) => spy.mockRestore()); }
  };

  // Control (no source): the factory is unchanged and the probes see the fresh authority.
  const plain = await attempt({}, { name: 'g3-fresh-plain' });
  expect(plain.settled.status).toBe('fulfilled');
  expect({ provider: plain.startedBefore.provider, identity: plain.startedBefore.identity }).toEqual({ provider: 1, identity: 1 });
  expect(plain.startedBefore.draw).toBeGreaterThanOrEqual(1);
  expect(plain.startedAfter).toEqual(ZERO);
  expect(policy.isArchiveOnly(plain.settled.value)).toBe(false);
  expect(plain.settled.value.keyPackageBytes()).toBeInstanceOf(Uint8Array);

  // 1. A source revoked before the call.
  const revoked = policy.markArchiveOnly({});
  const early = await attempt(revoked, { name: 'g3-fresh-revoked', containment: revoked });
  // 2. A source revoked in a microtask while the factory awaits initWasm.
  const lateSource = {};
  const late = await attempt(lateSource, { name: 'g3-fresh-late', containment: lateSource },
    () => queueMicrotask(() => { policy.markArchiveOnly(lateSource); }));
  // 3. An engine born linked to a live source, then the source is revoked.
  const source = {};
  const linked = await attempt(source, { name: 'g3-fresh-linked', containment: source });
  const born = linked.settled.status === 'fulfilled' ? linked.settled.value : null;
  const bornLive = born !== null && !policy.isArchiveOnly(born) && born.keyPackageBytes() instanceof Uint8Array;
  policy.markArchiveOnly(source);
  const measured = effects();
  let revokedWithSource;
  try {
    revokedWithSource = born !== null && policy.isArchiveOnly(born) && denial(() => born.keyPackageBytes(), measured) && measured.zero();
  } finally { measured.restore(); }
  // 4. A source that is neither an object nor a function.
  const malformed = [];
  for (const containment of [null, 'source', 7]) malformed.push(await attempt(containment, { name: 'g3-fresh-malformed', containment }));
  // 5. A name that is not a primitive string would run caller code between Provider and Identity.
  const hostileSource = {};
  const coerced = jest.fn(function charCodeAt(index) {
    policy.markArchiveOnly(hostileSource);
    return String.prototype.charCodeAt.call(this, index);
  });
  const hostile = await attempt(hostileSource, {
    name: Object.assign(new String('g3-fresh-hostile'), { charCodeAt: coerced }), containment: hostileSource,
  });

  // Safety (INV-1): no Provider, Identity or draw starts once the source is contained.
  expect({ early: early.startedAfter, late: late.startedAfter, hostile: hostile.startedAfter })
    .toEqual({ early: ZERO, late: ZERO, hostile: ZERO });
  // Outcome: a revoked source and a malformed argument are refused before any construction.
  expect({ early: early.settled, late: late.settled })
    .toEqual({ early: { status: 'rejected', reason: refused }, late: { status: 'rejected', reason: refused } });
  expect([early, late, hostile, ...malformed].map((made) => made.startedBefore)).toEqual(new Array(3 + malformed.length).fill(ZERO));
  for (const made of malformed) {
    expect(made.settled.status).toBe('rejected');
    expect(made.settled.reason).toBeInstanceOf(TypeError);
    expect(made.settled.reason.message).toBe('MlsEngine.create: containment must be an object');
    expect(made.startedAfter).toEqual(ZERO);
  }
  expect(hostile.settled.status).toBe('rejected');
  expect(hostile.settled.reason).toBeInstanceOf(TypeError);
  expect(hostile.settled.reason.message).toBe('MlsEngine.create: name must be a string when a containment source is given');
  expect(coerced).not.toHaveBeenCalled();
  expect(policy.isArchiveOnly(hostileSource)).toBe(false);
  // The engine born linked was live with its source and is revoked with it, before any effect.
  expect(linked.settled.status).toBe('fulfilled');
  expect({ bornLive, revokedWithSource }).toEqual({ bornLive: true, revokedWithSource: true });
  expect({ provider: linked.startedBefore.provider, identity: linked.startedBefore.identity }).toEqual({ provider: 1, identity: 1 });
  expect(linked.startedBefore.draw).toBeGreaterThanOrEqual(1);
  expect(linked.startedAfter).toEqual(ZERO);
  // Witness: the late source was revoked by the armed microtask, after the factory had been entered.
  expect(policy.isArchiveOnly(lateSource)).toBe(true);
});
