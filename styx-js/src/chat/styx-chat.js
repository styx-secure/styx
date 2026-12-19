// styx-chat.js — the multi-contact orchestrator.
//
// Ties together per-contact MLS sessions (MlsEngine/MlsSession), the contact
// roster (ContactRoster), a message store, and a transport, exposing the
// StyxChat contract consumed by the frontend. Dependency-injected so it can be
// unit-tested with an in-memory transport and store; the browser wiring
// (EncryptedKeyStore + IndexedDB + WebRTC/Nostr transport) is assembled on top.
//
// Wire protocol (opaque bytes over the transport, JSON envelope):
//   { t:'welcome', from:{pubkey}, welcome, tree, groupId, hmac } — group join material.
//       `hmac` is HMAC-SHA256 over the invite nonce (see createQrInvite): it proves
//       the sender scanned our QR. Without it the welcome is dropped.
//   { t:'app',     ct }                                   — encrypted app message
//   { t:'typing',  on }                                   — ephemeral typing signal

import {
  bytesToHex, bytesToBase64, base64ToBytes, utf8Encode, utf8Decode, uuidv4, EventEmitter,
  concatBytes, constantTimeEqual, randomBytes,
} from '../utils.js';
import { schnorr } from '@noble/curves/secp256k1';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { MlsEngine, MlsBindingError } from '../crypto/mls/mls-engine.js';
import {
  assertEmissionAllowed, isArchiveOnly, linkContainment, RecoveryRequiredError,
} from '../crypto/mls/archive-only.js';
import {
  MlsStateError,
  MlsStateErrorCodes,
  detectMlsStateFormat,
  encodeMlsStateEnvelope,
  parseMlsStateEnvelope,
  assertMlsStateCompatibility,
} from '../storage/mls-state-envelope.js';
import {
  MLS_STATE_KEY,
  MLS_MIGRATION_PENDING_KEY,
  MLS_MIGRATION_BACKUP_KEY,
  migrateLegacyMlsState,
} from '../storage/mls-state-migration.js';
import { ContactRoster } from './contact-roster.js';
import {
  INBOUND_DISCARD_REASONS,
  MAX_MESSAGE_TEXT_LENGTH,
  classifyInboundPayload,
  normalizeStoredMessages,
} from './inbound-payload.js';
import { EncryptedKeyStore } from '../storage/encrypted-key-store.js';
import { registrationDigest } from '../push/registration-digest.js';
import { LocalStorageBackend } from '../storage/local-storage-backend.js';
import { BroadcastChannelTransport } from '../transport/broadcast-channel-transport.js';
import { NostrChatTransport } from '../transport/nostr-chat-transport.js';

/** Where the outstanding QR invite's nonce is kept, so it survives a reload. */
const INVITE_NONCE_KEY = 'invite:nonce';

// The pre-Welcome buffer is deliberately small and short-lived. It exists only
// to tolerate relay reordering while a QR invite is outstanding; it is not an
// unauthenticated inbox.
const PENDING_APP_TTL_MS = 120_000;
const PENDING_APP_MAX_PER_SENDER = 16;
const PENDING_APP_MAX_TOTAL = 64;
const PENDING_APP_MAX_ENVELOPE_BYTES = 256 * 1024;
const PENDING_APP_MAX_BYTES_PER_SENDER = 1024 * 1024;
const PENDING_APP_MAX_BYTES_TOTAL = 4 * 1024 * 1024;
const SEEN_INCOMING_MAX = 5000;

/**
 * Largest transport envelope the chat decodes, in bytes, checked before UTF-8
 * and JSON decoding. It leaves room for the largest legitimate message (a text
 * of MAX_MESSAGE_TEXT_LENGTH characters in the worst JSON escaping, encrypted
 * and base64-encoded).
 */
export const MAX_WIRE_ENVELOPE_BYTES = 1024 * 1024;

/** Storage key: false when the user turned read receipts off (absent = on). */
const READ_RECEIPTS_KEY = 'read-receipts';
/** Storage key: ids of inbound messages a 'read' receipt was already sent for. */
const READ_SENT_KEY = 'read-sent';
/** How many acknowledged message ids are remembered (oldest dropped first). */
const READ_SENT_MAX = 5000;

/** Restore the remembered read-receipt ids, dropping anything that is not a valid id. */
function loadReadSent(raw) {
  if (!Array.isArray(raw)) return new Set();
  // A stored message id: a non-empty string of at most 128 characters (as inbound validation).
  const valid = (id) => typeof id === 'string' && id.length > 0 && id.length <= 128;
  return new Set(raw.filter(valid).slice(-READ_SENT_MAX));
}

/** A group map with no prototype, so no stored key can collide with Object.prototype. */
function groupMap(raw) {
  const groups = Object.create(null);
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    for (const [contactPubkey, groupId] of Object.entries(raw)) groups[contactPubkey] = groupId;
  }
  return groups;
}

/** Return an own data property without invoking an attacker-controlled getter. */
function dataProperty(value, key) {
  try {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return undefined;
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
  } catch {
    return undefined;
  }
}

function appCiphertext(env) {
  if (dataProperty(env, 't') !== 'app') return null;
  const ct = dataProperty(env, 'ct');
  return typeof ct === 'string' ? ct : null;
}

function defaultBackend(ns) {
  if (typeof localStorage !== 'undefined') {
    return new LocalStorageBackend(`styxchat:${ns ? `${ns}:` : ''}`);
  }
  throw new Error('StyxChat: no storage backend available — inject one via init({ backend })');
}

/** Minimal in-memory message log (swap for an IndexedDB-backed store later). */
export class MemoryMessageStore {
  constructor() { this._byContact = new Map(); }
  async append(msg) {
    const list = this._byContact.get(msg.contactPubkey) || [];
    list.push(msg);
    this._byContact.set(msg.contactPubkey, list);
  }
  async list(pubkey, { before, limit = 25 } = {}) {
    const all = (this._byContact.get(pubkey) || []).slice();
    const arr = before ? all.filter((m) => m.ts < before) : all;
    return arr.slice(Math.max(0, arr.length - limit));
  }
  async remove(pubkey) { this._byContact.delete(pubkey); }
  /** Plain-object snapshot for persistence. */
  snapshot() { return Object.fromEntries(this._byContact); }
  /** Load a snapshot produced by snapshot(). */
  hydrate(obj) { this._byContact = new Map(Object.entries(obj || {})); }
}

/**
 * Normalise an alias received from the network. Strips C0/C1 control characters
 * and Unicode bidirectional overrides (which let an attacker render a misleading
 * name), then trims and caps the length.
 * @param {unknown} raw
 * @returns {string} '' when nothing legible remains
 */
export function sanitizeAlias(raw) {
  const stripped = String(raw ?? '')
    // Strip characters that let an attacker forge a misleading display name:
    // C0 (0000-001F), DEL+C1 (007F-009F), Arabic letter mark (061C), zero-width
    // and directional marks (200B-200F), word joiner (2060), bidi isolates
    // (2066-2069) and embeddings/overrides (202A-202E), and the BOM (FEFF).
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2060\u2066-\u2069\u202A-\u202E\uFEFF]/g, '')
    .trim();
  // Cap by code point so an astral char (emoji) is never split into a lone surrogate.
  return [...stripped].slice(0, 64).join('');
}

/**
 * Render 32 secret bytes as 60 decimal digits grouped in fives — short enough to
 * read over the phone, wide enough that a collision is not findable.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function formatSafetyNumber(bytes) {
  let n = 0n;
  for (const byte of bytes) n = (n << 8n) | BigInt(byte);
  let digits = '';
  for (let i = 0; i < 60; i += 1) {
    digits = String(n % 10n) + digits;
    n /= 10n;
  }
  return digits.match(/.{5}/g).join(' ');
}

export class StyxChat {
  /**
   * @param {object} deps
   * @param {{pubkey:string, alias:string}} deps.identity local identity
   * @param {import('../crypto/mls/mls-engine.js').MlsEngine} deps.engine
   * @param {import('./contact-roster.js').ContactRoster} deps.roster (loaded)
   * @param {{send:Function, onMessage:Function}} deps.transport
   * @param {object} [deps.store] message store (defaults to in-memory)
   */
  /**
   * Two modes:
   * - Dependency-injected (tests): pass { identity, engine, roster, transport, store }.
   * - App: `new StyxChat()` then `await init({ password })` assembles real deps.
   */
  constructor(deps = {}) {
    this._emitter = new EventEmitter();
    this._unsubs = [];
    this._started = false;
    this._assembled = false;
    this._store = deps.store || new MemoryMessageStore();
    this._groups = groupMap(); // contactPubkey -> MLS groupId (persisted in app mode)
    this._pendingApp = new Map(); // from -> [{ env, receivedAt, byteLength, order }]
    this._pendingAppBytes = 0;
    this._pendingAppOrder = 0;
    this._seenIncoming = new Set(); // inbound message ids already surfaced (dedup relay replay)
    this._readSent = new Set(); // inbound message ids we've already sent a 'read' receipt for (persisted in app mode)
    this._readReceipts = true; // the user may turn 'read' receipts off (persisted in app mode)
    this._inviteNonce = null; // nonce of the outstanding QR invite, if any (single-use)
    this._pending = new Map(); // pubkey -> { pubkey, alias? } authenticated, not yet a contact
    // Authenticated inbound payloads discarded because a field failed validation,
    // per reason (see inbound-payload.js). Runtime only, never persisted.
    this._inboundDiscards = Object.fromEntries(INBOUND_DISCARD_REASONS.map((r) => [r, 0]));
    this._storedMessagesDropped = 0; // stored messages dropped at load (invalid fields)
    if (deps.identity && deps.engine && deps.roster && deps.transport) {
      this._identity = { ...deps.identity };
      this._engine = deps.engine;
      linkContainment(this, deps.engine);
      this._roster = deps.roster;
      this._transport = deps.transport;
      this._wireRoster();
      this._assembled = true;
    }
  }

  /**
   * Whether an identity already exists in the given (or default) backend.
   * @param {object} [opts] @param {object} [opts.backend]
   * @returns {Promise<boolean>}
   */
  static async hasIdentity({ backend, ns } = {}) {
    const be = backend || defaultBackend(ns);
    return new EncryptedKeyStore({ backend: be }).hasIdentity();
  }

  /**
   * Assemble real dependencies (first run creates an Ed25519 identity, else
   * unlocks it) and, by default, start. On the app path pass only { password }; tests may
   * override { backend, channelName, alias }.
   * @param {boolean} [opts.allowInsecureTransport=false] permit the unauthenticated
   *   BroadcastChannel fallback when no relays are given (development only).
   * @param {boolean} [opts.autoStart=true] defer all transport activity until
   *   an explicit start(), so pre-network migration gates can run safely.
   * @returns {Promise<{pubkey:string, alias:string}>}
   */
  async init({
    password, backend, channelName, alias, ns, relays,
    allowInsecureTransport = false, autoStart = true,
  } = {}) {
    if (typeof autoStart !== 'boolean') throw new TypeError('StyxChat: autoStart must be boolean');
    if (!this._assembled) {
      const be = backend || defaultBackend(ns);
      const keyStore = new EncryptedKeyStore({ backend: be });
      // The addressable identity is a secp256k1 (Nostr) key: pubkey doubles as
      // the Nostr address and the MLS credential label.
      let sk;
      let aliasVal;
      if (await keyStore.hasIdentity()) {
        sk = await keyStore.unlock({ password }); // throws on wrong password
        aliasVal = (await be.get('alias')) || 'Io';
      } else {
        sk = schnorr.utils.randomPrivateKey();
        await keyStore.initialize({ password, secret: sk });
        aliasVal = alias || 'Io';
        await be.set('alias', aliasVal);
      }
      const pubkey = bytesToHex(schnorr.getPublicKey(sk));
      this._identity = { pubkey, alias: aliasVal };
      this._nostrSecret = sk;
      this._backend = be;
      this._keyStore = keyStore;

      // Restore MLS state if present; create fresh ONLY when no state exists at all.
      // Everything else is fail-closed (migration policy §2): a state we cannot parse,
      // migrate or restore raises a structured MlsStateError from init() — it never
      // degrades into a fresh engine, which would silently lose the MLS session.
      // PRECONDITION on the app path: the caller holds the MLS writer Web Lock.
      this._engine = await this._loadOrCreateEngine(be, pubkey);
      linkContainment(this, this._engine);

      this._roster = new ContactRoster({ backend: be });
      await this._roster.load();

      // Restore message history. A stored message whose id, text or ts is outside
      // the accepted bounds (written before inbound validation existed) is dropped
      // here; the cleaned history is written back at the next save.
      const restored = normalizeStoredMessages(await be.get('msgs'));
      this._storedMessagesDropped = restored.dropped;
      this._store.hydrate(restored.messages);

      // An invite shown before a reload must still be joinable: restore its nonce.
      const savedNonce = await be.get(INVITE_NONCE_KEY);
      if (savedNonce) this._inviteNonce = base64ToBytes(savedNonce);

      // Read receipts: the user's choice, and the messages already acknowledged,
      // so a reload never acknowledges the same message again.
      this._readReceipts = (await be.get(READ_RECEIPTS_KEY)) !== false;
      this._readSent = loadReadSent(await be.get(READ_SENT_KEY));

      // Reload previously-established sessions from the restored state. Each group
      // is re-bound to its contact: a stored group whose peer is not that contact,
      // or that is already another contact's session, is not loaded (the contact
      // then has no session, as when its group is missing).
      this._groups = groupMap(await be.get('mls:groups'));
      for (const [contactPubkey, groupId] of Object.entries(this._groups)) {
        try {
          this._engine.loadSession(contactPubkey, groupId, { expectedPeer: contactPubkey });
        } catch (e) {
          if (!(e instanceof MlsBindingError)) throw e;
        }
      }

      if (relays && relays.length) {
        this._transport = new NostrChatTransport({ secretKey: sk, pubkey, relays });
      } else if (allowInsecureTransport) {
        // Dev/offline only: BroadcastChannel carries no signatures (see its docs).
        this._transport = new BroadcastChannelTransport(pubkey, {
          ...(channelName ? { channelName } : {}),
          allowInsecure: true,
        });
      } else {
        throw new Error(
          'StyxChat: no authenticated transport — pass relays, or allowInsecureTransport:true for dev',
        );
      }
      this._wireRoster();
      this._assembled = true;
    }
    if (autoStart) await this.start();
    return this.me;
  }

  /** Wire up the transport receive handler and connect it. Idempotent. */
  async start() {
    if (this._started) return;
    this._offTransport = this._transport.onMessage((from, bytes) => this._onWire(from, bytes));
    await this._transport.connect?.(); // relays: connect + subscribe; BroadcastChannel: no-op

    // Mobile browsers suspend backgrounded tabs and kill the relay socket; force
    // a reconnect + re-subscribe when the app returns to the foreground so
    // messages that arrived meanwhile are delivered.
    if (typeof document !== 'undefined' && this._transport.reconnect) {
      let lastWake = 0;
      this._onWake = () => {
        if (document.visibilityState !== 'visible') return;
        const now = Date.now();
        if (now - lastWake < 3000) return; // debounce: avoid reconnect churn
        lastWake = now;
        Promise.resolve(this._transport.reconnect()).catch(() => {});
      };
      document.addEventListener('visibilitychange', this._onWake);
      window.addEventListener('online', this._onWake);
    }
    this._started = true;
  }

  /**
   * True when any in-memory or restored state represents an unfinished pairing.
   * This is intentionally evaluated before transport start: identity migration
   * must fail closed rather than race an inbound Welcome.
   */
  async hasActivePairing() {
    if (!this._assembled) throw new Error('StyxChat: call init() before checking pairing state');
    if (this._inviteNonce !== null || this._pending.size > 0) return true;
    for (const contactPubkey of Object.keys(this._groups)) {
      // A persisted MLS group without a roster entry is a scanner-side pairing
      // awaiting explicit confirmation. Established contacts are not active pairings.
      // eslint-disable-next-line no-await-in-loop
      if (await this._roster.get(contactPubkey) === null) return true;
    }
    return false;
  }

  /** @private */
  _wireRoster() {
    this._unsubs.push(this._roster.onChanged((list) => this._emitter.emit('contacts', list)));
  }

  get me() { return { pubkey: this._identity.pubkey, alias: this._identity.alias }; }

  async setAlias(alias) {
    this._identity.alias = String(alias);
    if (this._backend) await this._backend.set('alias', this._identity.alias);
    return this.me;
  }

  /**
   * Sign a push-bridge registration with the internal Nostr secret. Keeps the
   * secret key encapsulated — callers get only a signature over the exact
   * (action, our pubkey, endpoint) digest, never a general signing oracle.
   * @param {'register'|'unregister'} action
   * @param {string} endpoint the Web Push subscription endpoint
   * @returns {Promise<string>} schnorr signature, hex
   */
  async signBridgeRegistration(action, endpoint) {
    assertEmissionAllowed(this);
    if (!this._nostrSecret) throw new Error('No identity to sign with');
    const digest = registrationDigest(action, this._identity.pubkey, endpoint);
    return bytesToHex(schnorr.sign(digest, this._nostrSecret));
  }

  async listContacts() { return this._roster.list(); }
  onContactsChanged(cb) { return this._emitter.on('contacts', cb); }
  onMessage(cb) { return this._emitter.on('message', cb); }
  onMessageState(cb) { return this._emitter.on('state', cb); }
  onTyping(cb) { return this._emitter.on('typing', cb); }
  /** An authenticated peer joined our group and awaits an explicit confirmPairing. */
  onPairing(cb) { return this._emitter.on('pairing', cb); }
  /**
   * A Welcome was dropped because the group's MLS credential did not match the peer
   * who sent it. The QR invite is spent and the user needs a fresh one — the UI should
   * say so rather than leaving them staring at a code that can no longer work.
   */
  onInviteRejected(cb) { return this._emitter.on('invite-rejected', cb); }

  /** Pairings authenticated but not yet accepted into the roster. */
  listPendingPairings() { return [...this._pending.values()]; }

  // ---- pairing (QR) ----
  async createQrInvite() {
    assertEmissionAllowed(this);
    // The nonce exists only in this QR and in our memory. Whoever joins must MAC
    // the welcome under it, proving they actually looked at this screen. The QR is
    // therefore the trust anchor, and it is single-use.
    const nonce = randomBytes(32);
    // Replacing the single outstanding invite retires its unauthenticated receive
    // window too. Frames admitted under the old QR must never cross into the new one.
    this._clearPendingApp();
    this._inviteNonce = nonce;
    const payload = {
      pubkey: this._identity.pubkey,
      alias: this._identity.alias,
      kp: bytesToBase64(this._engine.keyPackageBytes()),
      nonce: bytesToBase64(nonce),
    };
    // Generating a KeyPackage stores its private key in the MLS provider; persist
    // it, and the nonce, so the invite still works if we reload before the peer joins.
    await this._persistMls();
    assertEmissionAllowed(this);
    await this._backend?.set(INVITE_NONCE_KEY, bytesToBase64(nonce));
    assertEmissionAllowed(this);
    return { qr: 'styx://invite/' + bytesToBase64(utf8Encode(JSON.stringify(payload))) };
  }

  async acceptQrInvite(qr) {
    assertEmissionAllowed(this);
    const inv = JSON.parse(utf8Decode(base64ToBytes(String(qr).replace('styx://invite/', ''))));
    // A3, scanner side: accepting an invite for a pubkey we already have a session
    // with would replace an established (possibly verified) conversation. Refuse —
    // re-pairing is a deliberate act (removeContact first).
    if (this._groups[inv.pubkey] || this._engine.session(inv.pubkey)) {
      throw new Error('A session with this contact already exists — remove it before re-pairing');
    }
    const invalidInvite = 'Invite rejected: the KeyPackage credential does not match the invite pubkey';
    let started;
    try {
      started = this._engine.startSession(inv.pubkey, base64ToBytes(inv.kp), { expectedPeer: inv.pubkey });
    } catch (e) {
      if (e instanceof MlsBindingError) throw new Error(invalidInvite);
      throw e;
    }
    const { welcome, ratchetTree, groupId } = started;
    // N2, scanner side: bind the KeyPackage credential to the pubkey the QR claims.
    // This is a consistency check, not the trust anchor — both values come from the
    // (possibly forged) QR, so an attacker who forges *both* to agree passes it. What
    // actually protects the scanner is (a) the in-person scan itself and (b) our
    // Welcome being addressed to inv.pubkey's Nostr address, so a forged-but-consistent
    // KeyPackage yields a group nobody can talk to, not a MITM. The check still earns
    // its place: it turns a merely-inconsistent forgery into an immediate, explained
    // rejection instead of a silently mislabelled contact.
    if (this._engine.peerIdentity(inv.pubkey) !== inv.pubkey) {
      this._engine.removeSession(inv.pubkey);
      throw new Error(invalidInvite);
    }
    this._groups[inv.pubkey] = groupId;
    await this._persistMls();
    assertEmissionAllowed(this);
    const nonce = inv.nonce ? base64ToBytes(inv.nonce) : new Uint8Array(0);
    try {
      await this._send(inv.pubkey, {
        t: 'welcome',
        from: { pubkey: this._identity.pubkey },
        welcome: bytesToBase64(welcome),
        tree: bytesToBase64(ratchetTree),
        groupId,
        hmac: bytesToBase64(this._welcomeMac(nonce, welcome, ratchetTree, groupId)),
      });
    } catch (e) {
      // Unchanged pairing behaviour: a welcome that reached no open relay
      // connection is not reported here (it never was); other errors still throw.
      if (e?.code !== 'NO_OPEN_RELAY') throw e;
    }
    // The inviter's alias came over the QR — the in-person channel — so it is a
    // trustworthy default here. Ours goes back encrypted, never on the wire.
    this._pending.set(inv.pubkey, { pubkey: inv.pubkey, alias: sanitizeAlias(inv.alias) });
    await this._sendIntro(inv.pubkey);
    return { contactPubkey: inv.pubkey };
  }

  /**
   * Accept a pending pairing into the roster. Nothing else creates a contact: a
   * valid welcome alone must not, or a stranger could add themselves silently.
   */
  async confirmPairing({ contactPubkey, alias }) {
    const pending = this._pending.get(contactPubkey);
    const finalAlias = sanitizeAlias(alias) || pending?.alias || contactPubkey;
    await this._roster.add({ pubkey: contactPubkey, alias: finalAlias, peerAlias: pending?.peerAlias });
    this._pending.delete(contactPubkey);
    return { contactPubkey };
  }

  async removeContact(pubkey) {
    await this._roster.remove(pubkey);
    await this._store.remove(pubkey);
    // Drop the MLS session and group mapping too, so the pubkey can be paired
    // again later. Without this, re-pairing would hit the A3 guard forever.
    this._engine.removeSession(pubkey);
    delete this._groups[pubkey];
    this._pending.delete(pubkey);
    await this._persistMls();
    // The removed history must leave the stored snapshot now, not at the next write.
    await this._persistMessages();
  }

  /**
   * A user-verifiable safety number for a contact, in the Signal tradition. It is
   * derived from the shared MLS group secret, so both genuine peers compute the
   * same 60 digits — while anyone sitting in the middle holds a different group
   * and cannot make the two sides agree. Read it aloud to detect a MITM.
   * @param {string} pubkey the contact's pubkey
   * @returns {string} 60 decimal digits in groups of five
   */
  safetyNumber(pubkey) {
    const session = this._engine.session(pubkey);
    if (!session) throw new Error(`No MLS session for ${pubkey}`);
    // Sort the pubkeys so both sides bind the same context.
    const [a, b] = [this._identity.pubkey, pubkey].sort();
    const secret = session.exportSecret('styx:safety-number:v1', utf8Encode(a + b), 32);
    return formatSafetyNumber(secret);
  }

  /** Record that this contact's safety number was compared out-of-band. */
  async setVerified(pubkey, verified) {
    return this._roster.setVerified(pubkey, verified);
  }

  // Remote (mnemonic → SPAKE2) pairing is a later phase.
  async startRemotePairing() { throw new Error('remote pairing not implemented yet'); }
  async joinRemotePairing() { throw new Error('remote pairing not implemented yet'); }

  // ---- messaging ----
  async sendText(pubkey, text) {
    assertEmissionAllowed(this);
    const session = this._engine.session(pubkey);
    if (!session) throw new Error(`No MLS session for ${pubkey}`);
    // The recipient discards a text over this bound, so refuse it before storing.
    const messageText = String(text);
    assertEmissionAllowed(this);
    if (messageText.length > MAX_MESSAGE_TEXT_LENGTH) {
      throw new RangeError(`StyxChat: message text exceeds ${MAX_MESSAGE_TEXT_LENGTH} characters`);
    }
    const msg = {
      id: uuidv4(), contactPubkey: pubkey, direction: 'out',
      text: messageText, ts: Date.now(), state: 'sending',
    };
    await this._store.append(msg);
    assertEmissionAllowed(this);
    await this._persistMessages();
    assertEmissionAllowed(this);
    this._emitter.emit('message', msg);
    await this._touch(pubkey, text, msg.ts, false);

    // The MLS plaintext is a typed payload: the sender's id + send time travel
    // (encrypted) so the recipient shows the real send time and can correlate
    // delivery/read receipts back to this exact message.
    assertEmissionAllowed(this);
    const ct = session.encrypt(utf8Encode(JSON.stringify({
      t: 'msg', id: msg.id, text: msg.text, ts: msg.ts,
    })));
    await this._persistMls(); // the ratchet advanced on encrypt
    try {
      await this._send(pubkey, { t: 'app', ct: bytesToBase64(ct) });
      // The transport resolves only once the event was written to at least one
      // open relay connection; it throws when none was open.
      this._setState(msg, 'sent');
    } catch (e) {
      if (e instanceof RecoveryRequiredError) throw e; // containment is not a transport failure
      this._setState(msg, 'failed');
    }
    return msg;
  }

  async listMessages(pubkey, opts) { return this._store.list(pubkey, opts); }

  /** Whether 'read' receipts are sent (on unless the user turned them off). */
  get readReceiptsEnabled() { return this._readReceipts; }

  /**
   * Turn 'read' receipts on or off. Off means markRead() still clears the unread
   * counter but sends nothing. Delivery receipts are unaffected. Persisted in
   * app mode.
   * @param {boolean} enabled
   */
  async setReadReceipts(enabled) {
    this._readReceipts = !!enabled;
    await this._backend?.set(READ_RECEIPTS_KEY, this._readReceipts);
  }

  /**
   * Clear a contact's unread counter and acknowledge reading.
   *
   * With `upToMessageId`, only inbound messages up to and including that message
   * in conversation order (by timestamp, ties in arrival order, as the app shows
   * them) are acknowledged, over the whole conversation: pass the newest message
   * the user actually has on screen. An id that is not in the conversation
   * acknowledges nothing. Without it, every inbound message in the last 1 000 is
   * acknowledged. Each message is acknowledged at most once, across reloads too
   * (within the newest 5 000 acknowledged ids).
   * @param {string} pubkey
   * @param {string} [upToMessageId]
   */
  async markRead(pubkey, upToMessageId) {
    if (isArchiveOnly(this)) return;
    try { await this._roster.clearUnread(pubkey); } catch { /* unknown contact */ }
    if (!this._readReceipts) return;
    // Acknowledge reading: one 'read' receipt per inbound message not yet acked.
    // Encrypted through MLS like any message — the relay only sees ciphertext.
    const scoped = upToMessageId !== undefined;
    let history = [];
    try {
      history = await this._store.list(pubkey, { limit: scoped ? Number.MAX_SAFE_INTEGER : 1000 });
    } catch { history = []; }
    if (scoped) {
      const ordered = history
        .map((m, i) => ({ m, i }))
        .sort((a, b) => ((a.m.ts - b.m.ts) || (a.i - b.i)))
        .map(({ m }) => m);
      const end = ordered.findIndex((m) => m.id === upToMessageId);
      history = end === -1 ? [] : ordered.slice(0, end + 1);
    }
    if (isArchiveOnly(this)) return;
    const toAck = history.filter((m) => m.direction === 'in' && !this._readSent.has(m.id));
    if (!toAck.length) return;
    for (const m of toAck) this._readSent.add(m.id); // in-memory reservation: concurrent calls skip these
    let acknowledged = 0;
    for (const m of toAck) {
      // eslint-disable-next-line no-await-in-loop
      await this._sendReceipt(pubkey, m.id, 'read');
      if (isArchiveOnly(this)) break; // counted only while still live right after the attempt
      acknowledged += 1;
    }
    for (const m of toAck.slice(acknowledged)) this._readSent.delete(m.id);
    if (acknowledged === 0 || isArchiveOnly(this)) return; // no new write once contained
    await this._persistReadSent();
  }

  /** Persist the acknowledged ids, oldest dropped beyond READ_SENT_MAX. No-op without a backend. @private */
  async _persistReadSent() {
    if (this._readSent.size > READ_SENT_MAX) {
      this._readSent = new Set([...this._readSent].slice(-READ_SENT_MAX));
    }
    await this._backend?.set(READ_SENT_KEY, [...this._readSent]);
  }

  /**
   * @private Introduce ourselves over the established session. The alias is an
   * application message inside MLS, so the relay never learns who is who.
   * Best-effort: a failed intro only costs a display name.
   */
  async _sendIntro(toPubkey) {
    if (isArchiveOnly(this)) return;
    const session = this._engine.session(toPubkey);
    if (!session) return;
    try {
      const ct = session.encrypt(utf8Encode(JSON.stringify({ t: 'intro', alias: this._identity.alias })));
      await this._persistMls(); // the ratchet advanced on encrypt
      await this._send(toPubkey, { t: 'app', ct: bytesToBase64(ct) });
    } catch { /* transport/session hiccup */ }
  }

  /** Send an encrypted delivery/read receipt for message `ref`. Best-effort. @private */
  async _sendReceipt(toPubkey, ref, kind) {
    if (isArchiveOnly(this)) return;
    const session = this._engine.session(toPubkey);
    if (!session) return;
    try {
      const ct = session.encrypt(utf8Encode(JSON.stringify({ t: 'receipt', ref, kind })));
      await this._persistMls(); // the ratchet advanced on encrypt
      await this._send(toPubkey, { t: 'app', ct: bytesToBase64(ct) });
    } catch { /* transport/session hiccup — receipts are best-effort */ }
  }

  async setTyping(pubkey, on) {
    assertEmissionAllowed(this);
    // Ephemeral: typing must not be stored/replayed by relays (would get stuck).
    // Best effort, as before: no open relay connection just means no indicator.
    if (!this._engine.session(pubkey)) return;
    try {
      await this._send(pubkey, { t: 'typing', on: !!on }, { ephemeral: true });
    } catch (e) {
      if (e?.code !== 'NO_OPEN_RELAY') throw e;
    }
  }

  destroy() {
    this._clearPendingApp();
    this._offTransport?.();
    this._unsubs.forEach((u) => u());
    this._unsubs = [];
    if (this._onWake && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this._onWake);
      window.removeEventListener('online', this._onWake);
      this._onWake = null;
    }
    this._transport?.close?.();
    this._started = false;
  }

  /**
   * Irreversibly wipe this identity from its backend.
   *
   * Order matters: tear down the transport and drop the in-RAM crypto engine first, so
   * nothing can write state back after the erase, then delete every key the backend
   * owns. This is the library half of a factory reset — the browser-global surfaces
   * (push subscription, Cache Storage, service worker, IndexedDB) are the caller's job,
   * because the library does not own them.
   */
  async wipe() {
    try { this.destroy(); } catch { /* best effort — we are erasing anyway */ }
    this._engine = null;
    this._groups = groupMap();
    this._readSent = new Set();
    await this._backend?.clear?.();
  }

  // ---- internals ----
  async _send(toPubkey, obj, opts) {
    assertEmissionAllowed(this);
    const bytes = utf8Encode(JSON.stringify(obj));
    assertEmissionAllowed(this);
    const send = this._transport.send;
    assertEmissionAllowed(this);
    await send.call(this._transport, toPubkey, bytes, opts);
  }

  /**
   * @private The pairing proof: HMAC-SHA256(qr nonce, welcome ‖ tree ‖ groupId).
   * Covering the group material means a spliced welcome fails the check.
   */
  _welcomeMac(nonce, welcomeBytes, treeBytes, groupId) {
    return hmac(sha256, nonce, concatBytes(welcomeBytes, treeBytes, utf8Encode(String(groupId))));
  }

  /**
   * @private Retire the outstanding QR invite.
   *
   * Called once a Welcome has been processed under this invite's nonce — whether we
   * kept the resulting group or rejected it. Either way the invite is spent: MLS
   * consumes the KeyPackage's private init key when it decrypts the Welcome, so no
   * further Welcome for this QR can ever be decrypted. Leaving the nonce behind would
   * advertise a pairing that cannot succeed.
   */
  async _retireInvite() {
    this._inviteNonce = null;
    this._clearPendingApp();
    await this._backend?.delete(INVITE_NONCE_KEY);
  }

  _clearPendingApp() {
    this._pendingApp.clear();
    this._pendingAppBytes = 0;
    this._pendingAppOrder = 0;
  }

  _prunePendingApp(now = Date.now()) {
    const expiresAt = now - PENDING_APP_TTL_MS;
    for (const [from, queue] of this._pendingApp) {
      let firstLive = 0;
      while (firstLive < queue.length && queue[firstLive].receivedAt <= expiresAt) {
        this._pendingAppBytes -= queue[firstLive].byteLength;
        firstLive += 1;
      }
      if (firstLive === 0) continue;
      if (firstLive === queue.length) this._pendingApp.delete(from);
      else this._pendingApp.set(from, queue.slice(firstLive));
    }
    if (this._pendingAppBytes < 0) this._pendingAppBytes = 0;
  }

  _dropPendingHead(from) {
    const queue = this._pendingApp.get(from);
    if (!queue?.length) return false;
    const [entry] = queue.splice(0, 1);
    this._pendingAppBytes -= entry.byteLength;
    if (!queue.length) this._pendingApp.delete(from);
    return true;
  }

  _pendingAppCount() {
    let count = 0;
    for (const queue of this._pendingApp.values()) count += queue.length;
    return count;
  }

  _evictOldestPending() {
    let oldestFrom = null;
    let oldestOrder = Infinity;
    for (const [from, queue] of this._pendingApp) {
      if (queue[0]?.order < oldestOrder) {
        oldestOrder = queue[0].order;
        oldestFrom = from;
      }
    }
    return oldestFrom === null ? false : this._dropPendingHead(oldestFrom);
  }

  _enqueuePendingApp(from, env, byteLength, now = Date.now()) {
    if (!this._inviteNonce || appCiphertext(env) === null) return false;
    if (!Number.isSafeInteger(byteLength) || byteLength < 0
      || byteLength > PENDING_APP_MAX_ENVELOPE_BYTES) return false;

    this._prunePendingApp(now);
    const queue = this._pendingApp.get(from) || [];
    queue.push({ env, receivedAt: now, byteLength, order: this._pendingAppOrder++ });
    this._pendingApp.set(from, queue);
    this._pendingAppBytes += byteLength;

    let senderBytes = queue.reduce((sum, entry) => sum + entry.byteLength, 0);
    while (queue.length > PENDING_APP_MAX_PER_SENDER
      || senderBytes > PENDING_APP_MAX_BYTES_PER_SENDER) {
      senderBytes -= queue[0].byteLength;
      this._dropPendingHead(from);
    }

    while (this._pendingAppCount() > PENDING_APP_MAX_TOTAL
      || this._pendingAppBytes > PENDING_APP_MAX_BYTES_TOTAL) {
      if (!this._evictOldestPending()) break;
    }
    return this._pendingApp.get(from)?.some((entry) => entry.env === env) ?? false;
  }

  _takePendingApp(from, now = Date.now()) {
    this._prunePendingApp(now);
    const queue = this._pendingApp.get(from) || [];
    this._pendingApp.delete(from);
    for (const entry of queue) this._pendingAppBytes -= entry.byteLength;
    if (this._pendingAppBytes < 0) this._pendingAppBytes = 0;
    return queue;
  }

  /**
   * Count one discarded inbound payload under its reason. Runtime only; the
   * counters are created on first use so the count never depends on how the
   * instance was assembled.
   * @param {string} reason one of INBOUND_DISCARD_REASONS
   */
  _countInboundDiscard(reason) {
    if (!this._inboundDiscards) {
      this._inboundDiscards = Object.fromEntries(INBOUND_DISCARD_REASONS.map((r) => [r, 0]));
    }
    this._inboundDiscards[reason] = (this._inboundDiscards[reason] || 0) + 1;
  }

  _rememberIncoming(id) {
    if (this._seenIncoming.has(id)) return false;
    this._seenIncoming.add(id);
    while (this._seenIncoming.size > SEEN_INCOMING_MAX) {
      this._seenIncoming.delete(this._seenIncoming.values().next().value);
    }
    return true;
  }

  _setState(msg, state) {
    msg.state = state;
    this._emitter.emit('state', msg.id, state);
  }

  async _touch(pubkey, preview, ts, incrementUnread) {
    try { await this._roster.touch(pubkey, { preview, ts, incrementUnread }); } catch { /* not yet a contact */ }
  }

  /**
   * @private Load the MLS engine from persisted state, migrating the legacy format
   * on the way, or create a fresh one when — and only when — no state exists.
   * @param {object} be the storage backend
   * @param {string} pubkey our identity (MLS credential label)
   * @returns {Promise<MlsEngine>}
   * @throws {MlsStateError} fail-closed on unknown/corrupted/incompatible state
   */
  async _loadOrCreateEngine(be, pubkey) {
    let saved = await be.get(MLS_STATE_KEY);
    let fmt = detectMlsStateFormat(saved);

    if (fmt === 'none') {
      const engine = await MlsEngine.create({ name: pubkey });
      await be.set('mls:idpk', bytesToBase64(engine.identityPublicKey()));
      return engine;
    }
    if (fmt === 'unknown') {
      throw new MlsStateError(MlsStateErrorCodes.INVALID, 'stored MLS state has an unrecognized shape');
    }

    // State exists in some form: the identity key MUST exist too. Its absence used to
    // fall through to a fresh engine — the forbidden silent-loss path.
    const savedIdPk = await be.get('mls:idpk');
    if (!savedIdPk) {
      throw new MlsStateError(
        MlsStateErrorCodes.INVALID,
        'MLS state exists but the identity public key is missing',
      );
    }
    let identityPubKey;
    try {
      identityPubKey = base64ToBytes(savedIdPk);
      if (typeof savedIdPk !== 'string' || identityPubKey.length === 0) throw new Error('empty');
    } catch {
      throw new MlsStateError(
        MlsStateErrorCodes.INVALID,
        'the stored MLS identity public key is not decodable',
      );
    }
    const restore = (stateBytes) => MlsEngine.restore({ name: pubkey, stateBytes, identityPubKey });

    // Migrate legacy state — and also RESUME a migration that crashed between its
    // write and cleanup steps: the state is already an envelope then, but the
    // pending/backup markers are still there, and the backup holds a plaintext
    // copy of the pre-migration state that must not outlive the migration.
    const hasLeftoverMarkers = (await be.get(MLS_MIGRATION_PENDING_KEY)) !== null
      || (await be.get(MLS_MIGRATION_BACKUP_KEY)) !== null;
    if (fmt === 'legacy-base64' || hasLeftoverMarkers) {
      await migrateLegacyMlsState({
        backend: be,
        restoreProbe: async (stateBytes) => { await restore(stateBytes); },
      });
      saved = await be.get(MLS_STATE_KEY); // reload; from here the envelope path applies
      fmt = detectMlsStateFormat(saved);
    }

    const { envelope, stateBytes } = parseMlsStateEnvelope(saved);
    assertMlsStateCompatibility(envelope);
    try {
      return await restore(stateBytes);
    } catch (err) {
      // Stable sub-code only — the runtime message never enters `details`
      // (closed allowlist, Issue #26); the original error rides on `cause`.
      throw new MlsStateError(
        MlsStateErrorCodes.RESTORE_FAILED,
        'the MLS runtime could not restore the persisted state',
        { causeCode: err?.code ?? 'unknown' },
        { cause: err },
      );
    }
  }

  /** Persist MLS state + group map so sessions survive a reload. No-op without a backend (DI/tests). */
  async _persistMls() {
    assertEmissionAllowed(this);
    if (!this._backend || !this._engine?.serializeState) return;
    await this._backend.set(MLS_STATE_KEY, encodeMlsStateEnvelope(this._engine.serializeState()));
    assertEmissionAllowed(this);
    await this._backend.set('mls:groups', this._groups);
    assertEmissionAllowed(this);
  }

  /** Persist message history. No-op without a backend (DI/tests). */
  async _persistMessages() {
    if (!this._backend || !this._store.snapshot) return;
    await this._backend.set('msgs', this._store.snapshot());
  }

  async _onWire(from, bytes) {
    if (isArchiveOnly(this)) return;
    if (typeof from !== 'string' || !from.length || from.length > 256) return;
    let env;
    let byteLength;
    try {
      byteLength = bytes.byteLength;
      // Bounded before the UTF-8 and JSON decoding.
      if (!Number.isSafeInteger(byteLength) || byteLength > MAX_WIRE_ENVELOPE_BYTES) return;
      env = JSON.parse(utf8Decode(bytes));
    } catch { return; }
    const type = dataProperty(env, 't');

    if (type === 'welcome') {
      // A welcome must never replace an established session (silent-MITM vector).
      if (this._groups[from] || this._engine.session(from)) return;
      // It must also prove the sender saw our QR: no pending invite, or a MAC that
      // does not verify under its nonce, means we are being injected into.
      const welcome = dataProperty(env, 'welcome');
      const tree = dataProperty(env, 'tree');
      const groupId = dataProperty(env, 'groupId');
      const welcomeHmac = dataProperty(env, 'hmac');
      if (!this._inviteNonce || typeof welcome !== 'string' || typeof tree !== 'string'
        || typeof groupId !== 'string' || groupId.length === 0
        || typeof welcomeHmac !== 'string') return;
      let welcomeBytes;
      let treeBytes;
      let bindingRefused = false;
      try {
        welcomeBytes = base64ToBytes(welcome);
        treeBytes = base64ToBytes(tree);
        const expected = this._welcomeMac(this._inviteNonce, welcomeBytes, treeBytes, groupId);
        if (!constantTimeEqual(expected, base64ToBytes(welcomeHmac))) return;
        // Join first: if the welcome bytes are malformed and joinSession throws, the
        // nonce must survive so the legitimate joiner (who saw the QR) can retry.
        // The engine also binds the group to the sender and to the group id we will
        // reload it with; a refused binding is handled as an identity mismatch below.
        this._engine.joinSession(from, welcomeBytes, treeBytes, { expectedPeer: from, groupId });
      } catch (e) {
        if (!(e instanceof MlsBindingError)) return;
        bindingRefused = true;
      }
      // N2: the MLS credential in the group we just joined must be the peer who sent
      // it. A valid MAC only proves the sender saw our QR — it does not prove the
      // group is theirs. Somebody who photographed the QR can relay a group built by
      // (or for) a third party, and we would file that conversation under the wrong
      // name: the safety number, the verified badge and "who am I talking to" would
      // all describe someone who is not in the room.
      if (bindingRefused || this._engine.peerIdentity(from) !== from) {
        this._engine.removeSession(from);
        // The invite is spent even though we rejected the group: processing the
        // Welcome made MLS consume the KeyPackage's private init key, so no later
        // Welcome for this QR can be decrypted. Retire the nonce too, rather than
        // leaving a pending invite that can no longer work, and tell the app so it
        // can ask the user for a fresh QR.
        await this._retireInvite();
        if (isArchiveOnly(this)) return;
        this._emitter.emit('invite-rejected', { from, reason: 'identity-mismatch' });
        return;
      }
      const queued = this._takePendingApp(from);
      await this._retireInvite(); // single-use: a photographed QR cannot be replayed
      if (isArchiveOnly(this)) return;
      if (groupId) this._groups[from] = groupId;
      try {
        await this._persistMls();
      } catch (e) {
        if (e instanceof RecoveryRequiredError) return; // contained while persisting: stop silently
        throw e;
      }
      // A welcome buys a pending pairing, not a contact: the user decides. Our
      // alias travels back encrypted (an intro), never in the cleartext envelope.
      const known = await this._roster.get(from);
      if (isArchiveOnly(this)) return;
      if (!known) {
        if (!this._pending.has(from)) this._pending.set(from, { pubkey: from });
        this._emitter.emit('pairing', { pubkey: from });
      }
      await this._sendIntro(from);
      await this._drainPending(from, queued); // messages that arrived before this Welcome
      return;
    }
    if (type === 'app') {
      if (appCiphertext(env) === null) return;
      if (this._engine.session(from)) {
        await this._processApp(from, env); // authenticated failures are dropped, never queued
      } else if (this._inviteNonce) {
        this._enqueuePendingApp(from, env, byteLength);
      }
      return;
    }
    if (type === 'typing') {
      const on = dataProperty(env, 'on');
      if (typeof on === 'boolean' && this._engine.session(from)) {
        this._emitter.emit('typing', from, on);
      }
    }
  }

  /** Decrypt + surface one app envelope. @returns {Promise<boolean>} handled (false = no session / not yet decryptable). */
  async _processApp(from, env) {
    if (isArchiveOnly(this)) return false;
    const ciphertext = appCiphertext(env);
    if (ciphertext === null) return false;
    const session = this._engine.session(from);
    if (!session) return false;
    let res;
    try { res = session.decrypt(base64ToBytes(ciphertext)); } catch { return false; }
    try {
      await this._persistMls(); // ratchet advanced on decrypt
    } catch (e) {
      if (e instanceof RecoveryRequiredError) return false; // contained while persisting: stop silently
      throw e;
    }
    if (isArchiveOnly(this)) return false; // before any use of the plaintext
    if (res.kind !== 'application') return true;

    // Decode the typed payload; tolerate a bare-string legacy plaintext. The
    // payload is authenticated but peer-chosen: every field that is stored or
    // shown is validated first, and a payload that fails is discarded and
    // counted. It never reaches the message store, the roster or the UI.
    let payload;
    try { payload = JSON.parse(utf8Decode(res.plaintext)); } catch { payload = null; }
    let inbound;
    if (!payload || typeof payload !== 'object') {
      const text = utf8Decode(res.plaintext);
      inbound = text.length > MAX_MESSAGE_TEXT_LENGTH
        ? { kind: 'discard', reason: 'invalid-text' }
        : { kind: 'msg', id: uuidv4(), text, ts: Date.now() };
    } else {
      inbound = classifyInboundPayload(payload);
    }

    if (inbound.kind === 'discard') {
      this._countInboundDiscard(inbound.reason);
      return true;
    }

    if (inbound.kind === 'intro') {
      // The name the peer declares for itself, arriving encrypted. Untrusted:
      // sanitize it. For an accepted contact it is recorded apart from the alias
      // the user chose, which it never replaces, and it leaves `verified` as it
      // is (verification binds the key, not a name). Before acceptance it is
      // the default the user may accept at confirmPairing, as before.
      const alias = sanitizeAlias(inbound.alias);
      if (alias) {
        const known = await this._roster.get(from);
        if (isArchiveOnly(this)) return false;
        if (known) await this._roster.setPeerAlias(from, alias);
        else this._pending.set(from, { pubkey: from, alias, peerAlias: alias });
      }
      return true;
    }

    if (inbound.kind === 'receipt') {
      // A delivery/read acknowledgement for one of our outgoing messages.
      // Never acknowledge a receipt — that would loop.
      this._emitter.emit('state', inbound.ref, inbound.receipt);
      return true;
    }

    // A chat message. Use the sender's id + send time; dedup relay replay.
    if (!this._rememberIncoming(inbound.id)) return true;
    const msg = {
      id: inbound.id, contactPubkey: from, direction: 'in',
      text: inbound.text, ts: inbound.ts, state: 'delivered',
    };
    await this._store.append(msg);
    if (isArchiveOnly(this)) return false;
    await this._persistMessages();
    if (isArchiveOnly(this)) return false;
    await this._touch(from, msg.text, msg.ts, true);
    if (isArchiveOnly(this)) return false;
    this._emitter.emit('message', msg);
    // Auto-acknowledge delivery (encrypted through MLS, opaque on the wire).
    await this._sendReceipt(from, inbound.id, 'delivered');
    return true;
  }

  /** Re-process queued app messages once a session exists (e.g. after the Welcome). */
  async _drainPending(from, queue = this._takePendingApp(from)) {
    if (!queue || !queue.length) return;
    for (const entry of queue) {
      if (entry.receivedAt <= Date.now() - PENDING_APP_TTL_MS) continue;
      // eslint-disable-next-line no-await-in-loop
      await this._processApp(from, entry.env);
    }
  }
}
