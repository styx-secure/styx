// M3-RECEIVE-2: real process kills of Bob's client over the reference
// receiver and the real MlsEngine, at every named step of every kind of
// snapshot rewrite and inside openCandidate. After each kill a new process
// recovers; a joint oracle then checks the durable state, the MLS state and
// the delivery log. STYX_CRASH_REPETITIONS (default 1) repeats the matrix;
// the evidence run uses 3.
import { describe, test, expect, beforeAll, afterAll, jest } from '@jest/globals';
import { spawn } from 'node:child_process';
import { writeFileSync, readFileSync, existsSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { WebSocket } from 'ws';
import { bytesToHex } from '../../src/utils.js';
import { WRITE_STEPS, sameProviderState, SNAPSHOT_NAME } from '../../reference/receive-state/index.js';
import {
  initWasm, tempRoot, removeTempRoots, party, loaded, relay, makeClient, counted, fastClock, holdClock, until, text, HANG_GUARD_MS,
} from './helpers.js';

jest.setTimeout(3_600_000);
const CHILD = new URL('./crash-child.js', import.meta.url).pathname;
const REPETITIONS = Number.parseInt(process.env.STYX_CRASH_REPETITIONS ?? '1', 10);
const MESSAGES = 3;
let originalWebSocket;
let relayHandle;
beforeAll(async () => {
  originalWebSocket = globalThis.WebSocket;
  globalThis.WebSocket = WebSocket;
  await initWasm();
  relayHandle = await relay();
});
afterAll(async () => {
  await relayHandle.close();
  globalThis.WebSocket = originalWebSocket;
  removeTempRoots();
});

function child(configPath) {
  return new Promise((resolve) => {
    const proc = spawn(process.execPath, ['--experimental-vm-modules', '--no-warnings', CHILD, configPath], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stderr = '';
    proc.stderr.on('data', (chunk) => { stderr += chunk; });
    proc.stdout.on('data', () => {});
    proc.on('exit', (exitCode, signal) => resolve({ exitCode, signal, stderr }));
  });
}

function readLog(path) {
  if (!existsSync(path)) return [];
  return readFileSync(path, 'utf8').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
}

/**
 * The records a child that is still running has finished writing. Only the lines it has terminated
 * with LF are parsed, and a terminated line that is not valid JSON still throws. The bytes after the
 * last LF are a record still being written, which a concurrent read can see in part: they are left
 * to a later poll and to `readLog`, which reads the whole log once every child has exited.
 */
function readLogWhileRunning(path) {
  if (!existsSync(path)) return [];
  const written = readFileSync(path, 'utf8');
  const terminated = written.slice(0, written.lastIndexOf('\n') + 1);
  return terminated.split('\n').filter(Boolean).map((line) => JSON.parse(line));
}

/** One case: fresh Alice and Bob, three messages, a killed run, a recovery run, a reply run. */
async function crashCase(killAt) {
  const root = tempRoot();
  const alice = party(root, 'alice');
  const bob = party(root, 'bob');
  // Alice: an SDK client over her own reference receiver, in this process.
  const aliceReceiver = alice.instance();
  const aliceClock = fastClock(50);
  const aliceClient = makeClient({
    urls: [relayHandle.url], keys: alice.keys, ports: counted(aliceReceiver), clock: aliceClock, receiptMode: 'RECIPIENT_RECEIPT',
    delivery: { deadlineMs: 600_000 },
  });
  expect((await aliceClient.start()).ok).toBe(true);
  // Alice's clock stands still while Bob's processes run: her delivery deadlines never depend on how
  // long they take on the host.
  const releaseAlice = holdClock(aliceClock);
  try {
    const logPath = join(root, 'bob.log');
    const base = { directory: bob.directory, atRestKeyHex: bytesToHex(bob.atRestKey), secretHex: bytesToHex(bob.keys.secret),
      identity: bob.identity, peer: alice.identity, relays: [relayHandle.url], messageCount: MESSAGES, logPath, timeoutMs: HANG_GUARD_MS };
    const configFor = (phase, kill) => {
      const path = join(root, `${phase}.json`);
      writeFileSync(path, JSON.stringify({ ...base, phase, killAt: kill }));
      return path;
    };
    const killConfig = configFor('kill', killAt);
    const killing = child(killConfig);
    expect(await until(() => existsSync(killConfig + '.kp'))).toBe(true);
    const keyPackage = Uint8Array.from(JSON.parse(readFileSync(killConfig + '.kp', 'utf8')));
    const welcome = await aliceReceiver.session.startSession({ peer: bob.identity, keyPackage });
    writeFileSync(killConfig + '.welcome.tmp', JSON.stringify({ welcome: [...welcome.welcome], ratchetTree: [...welcome.ratchetTree] }));
    renameSync(killConfig + '.welcome.tmp', killConfig + '.welcome');
    expect(await until(() => readLogWhileRunning(logPath).some((line) => line.kind === 'paired'))).toBe(true);
    const deliveries = [];
    for (let i = 0; i < MESSAGES; i += 1) {
      const sent = await aliceClient.client.send({ recipient: bob.identity, payload: text(`m${i}`) });
      expect(sent.ok).toBe(true);
      deliveries.push(sent.value.deliveryId);
    }
    expect(await until(() => [...relayHandle.events.values()].filter((e) => e.kind === 4741
      && e.tags.some(([t, v]) => t === 'p' && v === bob.identity)).length === MESSAGES)).toBe(true);
    const expected = [...relayHandle.events.values()]
      .filter((e) => e.kind === 4741 && e.tags.some(([t, v]) => t === 'p' && v === bob.identity)).map((e) => e.id);
    const killed = await killing;
    const archiveAfterKill = readFileSync(join(bob.directory, SNAPSHOT_NAME));
    const recovered = await child(configFor('verify', null));
    const replied = await child(configFor('reply', null));
    const lines = readLog(logPath);
    const of = (run, kind) => lines.filter((l) => l.run === run && l.kind === kind);
    const reached = of('kill', 'kill').length === 1;
    // --- the joint oracle ---
    const problems = [];
    if (reached && killed.signal !== 'SIGKILL') problems.push(`kill run ended with ${killed.exitCode}/${killed.signal}`);
    if (!reached && killed.exitCode !== 0) problems.push(`kill point not reached and kill run failed: ${killed.exitCode} ${killed.stderr.slice(0, 400)}`);
    if (recovered.exitCode !== 0) problems.push(`recovery run failed: ${recovered.exitCode}/${recovered.signal} ${recovered.stderr.slice(0, 400)}`);
    if (replied.exitCode !== 0) problems.push(`reply run failed: ${replied.exitCode}/${replied.signal} ${replied.stderr.slice(0, 400)}`);
    const recoveryLoad = of('verify', 'load')[0];
    if (!recoveryLoad || recoveryLoad.code !== null) problems.push(`recovery load: ${JSON.stringify(recoveryLoad)}`);
    // 1. No staged event lost: every stage that returned before the kill is in the recovered seen set.
    for (const line of of('kill', 'stage-ok')) if (!recoveryLoad?.seen?.includes(line.id)) problems.push(`staged ${line.id} lost`);
    // 2. No committed id processed by MLS again after the restart: every id durably committed at the
    //    recovery (seen and not PENDING in the recovered snapshot), and every commit that returned.
    const committed = new Set(of('kill', 'commit-ok').map((l) => l.id));
    if (recoveryLoad?.seen) for (const id of recoveryLoad.seen) if (!recoveryLoad.pending.includes(id)) committed.add(id);
    for (const line of [...of('verify', 'open'), ...of('reply', 'open')]) {
      if (line.id === null || committed.has(line.id)) problems.push(`committed ${line.id} opened again`);
    }
    // 3. Every pre-kill application delivery has the expected payload and a
    // durable application commit before it. No uncommitted candidate is emitted.
    const durableWrites = lines.filter((l) => l.run === 'kill' && l.kind === 'durable-step');
    for (const line of of('kill', 'delivered')) {
      const index = expected.indexOf(line.id);
      if (index < 0 || line.payload !== `m${index}`) problems.push(`payload/order ${line.id}`);
      const before = lines.slice(0, lines.indexOf(line));
      if (!before.some((l) => l.kind === 'commit-ok' && l.id === line.id && l.type === 'application')) problems.push(`delivery before commit ${line.id}`);
    }
    // No open, commitment, ack/receipt consumption or checkpoint after restart.
    for (const phase of ['verify', 'reply']) {
      if (of(phase, 'open').length || of(phase, 'durable-step').length) problems.push(`post-restart MLS/write ${phase}`);
      if (of(phase, 'contained')[0]?.done !== true) problems.push(`not contained ${phase}`);
      const send = of(phase, 'send')[0];
      if (!send || send.ok || send.code !== 'E_SDK_SESSION_FAILED') problems.push(`post-restart emission ${phase}`);
    }
    const final = of('reply', 'final')[0];
    const initial = of('verify', 'final')[0];
    if (!final || final.code !== null || !initial || initial.code !== null) problems.push('final archive unavailable');
    else {
      for (const key of ['seen', 'pending', 'ready', 'acknowledged', 'receiptsDue', 'cursors']) {
        if (JSON.stringify(final[key]) !== JSON.stringify(initial[key])) problems.push(`archive changed: ${key}`);
      }
      // Retain the candidate/checkpoint oracle using data from the confined
      // preview and the last rewrite known to have crossed rename. Denial alone
      // would not detect a checkpoint that lagged the committed candidate.
      const last = durableWrites.at(-1);
      if (!last?.mlsState || !sameProviderState(Buffer.from(last.mlsState, 'base64'), Buffer.from(final.mlsState, 'base64'))) {
        problems.push('durable candidate/provider checkpoint mismatch');
      }
      for (const line of of('kill', 'ack-ok')) if (!final.acknowledged.includes(line.id)) problems.push(`ack lost ${line.id}`);
      for (const line of of('kill', 'receiptDone-ok')) if (final.receiptsDue.includes(line.id)) problems.push(`receiptDone lost ${line.id}`);
      for (const id of committed) if (final.pending.includes(id)) problems.push(`committed candidate pending ${id}`);
    }
    if (!readFileSync(join(bob.directory, SNAPSHOT_NAME)).equals(archiveAfterKill)) problems.push('restart rewrote encrypted archive');
    const reader = bob.instance({ mode: 'open' });
    await loaded(reader, bob.identity);
    for (const event of [...relayHandle.events.values()].filter((e) => expected.includes(e.id))) {
      const ciphertext = Uint8Array.from(Buffer.from(event.content, 'base64'));
      await expect(reader.session.openCandidate({ sender: alice.identity, ciphertext }))
        .rejects.toThrow(expect.objectContaining({ code: 'RECOVERY_REQUIRED' }));
    }
    // Receipts already completed in the live run are still observable at Alice;
    // obligations interrupted by the kill remain stored and cannot emit again.
    for (const line of of('kill', 'receiptDone-ok')) {
      const index = expected.indexOf(line.id);
      if (index >= 0 && !(await until(() => aliceClient.events.some((e) => e.deliveryId === deliveries[index]
        && e.state === 'RECIPIENT_RECEIPT_RECEIVED')))) problems.push(`lost live receipt ${line.id}`);
    }
    return { reached, problems, opens: lines.filter((l) => l.kind === 'open').length };
  } finally {
    releaseAlice();
    await aliceClient.client.shutdown();
  }
}

const OPERATIONS = ['stage', 'commit', 'ack', 'receiptDone', 'commitCursor', 'seal'];
const POINTS = [];
for (let repetition = 0; repetition < REPETITIONS; repetition += 1) {
  for (const operation of OPERATIONS) {
    for (const step of WRITE_STEPS) {
      const occurrence = operation === 'seal' || operation === 'commitCursor' ? 1 : 1 + (repetition % MESSAGES);
      POINTS.push({ operation, step, occurrence, repetition });
    }
  }
  POINTS.push({ operation: 'candidate', step: 'openCandidate', occurrence: 1 + (repetition % MESSAGES), repetition });
}

describe('real process kills with the reference receiver (criterion 3, PR2)', () => {
  test.each(POINTS.map((p) => [`${p.operation}/${p.step}#${p.occurrence} (repetition ${p.repetition + 1})`, p]))(
    'kill at %s: archive preserves staged/committed state, ordering and candidate checkpoint; restart emits nothing',
    async (_label, point) => {
      const result = await crashCase({ operation: point.operation, step: point.step, occurrence: point.occurrence });
      expect(result.problems).toEqual([]);
      expect(result.reached).toBe(true);
    },
  );
});
