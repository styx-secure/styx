// One process of the real crash oracle. Only the killed run creates authority;
// every later process opens the resulting archive without MLS processing/output.
import { openSync, writeSync, fsyncSync, closeSync, readFileSync, existsSync, writeFileSync, renameSync } from 'node:fs';
import { WebSocket } from 'ws';
import { hexToBytes, bytesToHex } from '../../src/utils.js';
import { MlsEngine } from '../../src/crypto/mls/mls-engine.js';
import { isArchiveOnly, linkContainment } from '../../src/crypto/mls/archive-only.js';
import { createReferenceReceiver } from '../../reference/receive-state/index.js';
import { makeClient, fastClock, until, sleep, WASM, SCOPE } from './helpers.js';

globalThis.WebSocket = WebSocket;
const configPath = process.argv[2];
const config = JSON.parse(readFileSync(configPath, 'utf8'));
const logFd = openSync(config.logPath, 'a');
function log(record) {
  writeSync(logFd, JSON.stringify({ run: config.phase, ...record }) + '\n');
  fsyncSync(logFd);
}
function die(where) { log({ kind: 'kill', where }); process.kill(process.pid, 'SIGKILL'); }

// Observe data produced by the confined operation, never activate serialized
// state. The parent compares the last installed/durable candidate to the archive.
let serialized = null;
const serialize = MlsEngine.prototype.serializeState;
MlsEngine.prototype.serializeState = function () {
  const value = serialize.call(this);
  serialized = new Uint8Array(value);
  return value;
};
const kill = config.killAt;
const occurrences = new Map();
let activeWrite = null;
let armed = false;
const hooks = {
  beforeStep: (step, operation) => {
    if (armed && step === 'temp-create') occurrences.set(operation, (occurrences.get(operation) ?? 0) + 1);
    if (step === 'directory-fsync' || step === 'reported') {
      const expectedMls = ['stage', 'ack', 'receiptDone', 'commitCursor'].includes(operation)
        ? receiver.inspect().mlsState : serialized;
      log({ kind: 'durable-step', step, operation, argument: activeWrite,
        mlsState: expectedMls === null ? null : Buffer.from(expectedMls).toString('base64') });
    }
    if (armed && kill !== null && kill.operation === operation && kill.step === step && occurrences.get(operation) === kill.occurrence) {
      die(`${operation}/${step}#${kill.occurrence}`);
    }
  },
  beforeCandidate: () => {
    occurrences.set('candidate', (occurrences.get('candidate') ?? 0) + 1);
    if (armed && kill !== null && kill.operation === 'candidate' && occurrences.get('candidate') === kill.occurrence) die(`candidate#${kill.occurrence}`);
  },
};
const keys = { secret: hexToBytes(config.secretHex), publicKey: config.identity };
const options = { directory: config.directory, atRestKey: hexToBytes(config.atRestKeyHex), identity: config.identity,
  mode: config.phase === 'kill' ? 'create' : 'open', wasmBytes: WASM };
const receiver = createReferenceReceiver({ ...options, hooks });
const byCiphertext = new Map();
const receiveState = linkContainment({ ...receiver.receiveState }, receiver.receiveState);
for (const name of ['stage', 'commit', 'ack', 'receiptDone', 'commitCursor']) {
  receiveState[name] = async (argument) => {
    activeWrite = argument;
    const value = await receiver.receiveState[name](argument);
    if (value && value.code === undefined && value.revision !== undefined) {
      if (name === 'stage') byCiphertext.set(bytesToHex(argument.event.ciphertext), argument.event.eventId);
      log({ kind: `${name}-ok`, id: argument.eventId ?? argument.event?.eventId ?? argument.relay, type: argument.result?.type });
    }
    return value;
  };
}
receiveState.load = async (argument) => {
  const value = await receiver.receiveState.load(argument);
  if (value.code === undefined) for (const entry of value.pending) byCiphertext.set(bytesToHex(entry.ciphertext), entry.eventId);
  log({ kind: 'load', code: value.code ?? null, pending: value.pending?.map((e) => e.eventId), seen: value.seen });
  return value;
};
const session = linkContainment({ ...receiver.session }, receiver.session);
session.openCandidate = async (argument) => {
  log({ kind: 'open', id: byCiphertext.get(bytesToHex(argument.ciphertext)) ?? null });
  return receiver.session.openCandidate(argument);
};
const delivered = new Map();
const h = makeClient({ urls: config.relays, keys, ports: { receiveState, session }, clock: fastClock(50) });
const started = await h.start({ onMessage: async (message) => {
  log({ kind: 'delivered', id: message.eventId, payload: new TextDecoder().decode(message.payload) });
  delivered.set(message.eventId, true);
  const acked = await h.client.acknowledgeMessage({ eventId: message.eventId });
  log({ kind: 'acknowledge', id: message.eventId, ok: acked.ok, code: acked.code ?? null });
} });
log({ kind: 'started', ok: started.ok, code: started.code ?? null });
if (!started.ok) process.exit(3);
let done;
if (config.phase === 'kill') {
  // Pair inside this process, after its first create/load. No KP/private state
  // crosses a process boundary; the parent sends only Welcome bytes back.
  const kp = await session.createKeyPackage();
  writeFileSync(configPath + '.kp.tmp', JSON.stringify([...kp]));
  renameSync(configPath + '.kp.tmp', configPath + '.kp');
  if (!(await until(() => existsSync(configPath + '.welcome'), config.timeoutMs))) process.exit(5);
  const welcome = JSON.parse(readFileSync(configPath + '.welcome', 'utf8'));
  await session.joinSession({ peer: config.peer, welcome: Uint8Array.from(welcome.welcome), ratchetTree: Uint8Array.from(welcome.ratchetTree) });
  occurrences.clear();
  armed = true;
  log({ kind: 'paired' });
  done = await until(() => {
    const now = receiver.inspect();
    const records = readFileSync(config.logPath, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    const pairedAt = records.findIndex((entry) => entry.run === config.phase && entry.kind === 'paired');
    const cursors = records.slice(pairedAt + 1).some((l) => l.kind === 'commitCursor-ok' && l.run === config.phase);
    return now.acknowledged.length === config.messageCount && now.receiptsDue.length === 0 && cursors;
  }, config.timeoutMs);
  if (done && kill?.operation === 'seal') {
    const sent = await h.client.send({ recipient: config.peer, payload: new TextEncoder().encode('fresh pre-kill reply') });
    log({ kind: 'send', ok: sent.ok, code: sent.code ?? null });
  }
} else {
  done = isArchiveOnly(session) && isArchiveOnly(receiveState) && isArchiveOnly(h.client);
  const sent = await h.client.send({ recipient: config.peer, payload: new TextEncoder().encode('denied after restart') });
  log({ kind: 'send', ok: sent.ok, code: sent.code ?? null });
  done = done && !sent.ok && sent.code === 'E_SDK_SESSION_FAILED';
  log({ kind: 'contained', done });
}
log({ kind: 'settled', done });
await sleep(50);
await h.client.shutdown();
const reader = createReferenceReceiver({ ...options, mode: 'open' });
const snapshot = await reader.receiveState.load({ identity: config.identity, scope: SCOPE });
log({ kind: 'final', code: snapshot.code ?? null, seen: snapshot.seen, pending: snapshot.pending?.map((e) => e.eventId),
  ready: snapshot.ready?.map((e) => e.eventId), acknowledged: snapshot.acknowledged,
  receiptsDue: snapshot.receiptsDue?.map((e) => e.eventId), cursors: snapshot.cursors?.length,
  mlsState: Buffer.from(reader.inspect().mlsState).toString('base64') });
closeSync(logFd);
process.exit(done ? 0 : 4);
