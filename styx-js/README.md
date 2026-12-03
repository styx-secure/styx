# Styx.js — Browser implementation and reference application

> ⚠️ **EXPERIMENTAL SOFTWARE** — This browser implementation has not completed an independent
> Styx security audit and is unsuitable for sensitive, high-risk, or life-critical use. A web
> origin controlled by an adversary can replace the delivered application code. E2EE is intended
> to keep message plaintext from relays when endpoints and delivered code are trustworthy, but
> relays can still observe transport metadata.

`styx-js` contains the active browser implementation of the Styx application protocol, reusable
browser-runtime components, and a minimal chat reference application. It is an implementation—not
the normative protocol and not a general-purpose messenger. The chat exists as an interoperability
harness and diagnostic surface for future product verticals such as Flegias.

The JavaScript ledger shares selected application-level formats and conformance vectors with the
Dart reference implementation. The JavaScript MLS chat and Dart ledger are separate cryptographic
systems and are intentionally not end-to-end interoperable.

The current compatibility direction prefers Marmot for a future MLS-over-Nostr profile, but this
repository does **not** currently claim Marmot wire compatibility. See the
[canonical vision](../specs/01-vision.md) and
[Phase A report](../docs/architecture/spikes/2026-08-08-marmot-openmls-phase-a.md).

The repository includes Jest, Playwright, and Dart/JavaScript conformance-vector suites. Passing
tests provide regression evidence; they are not a security audit.

> **V1 remote-ledger containment:** recognized inbound ledger events are rejected with
> `STYX_V1_REMOTE_ADMISSION_DISABLED` before model construction or persistence. Local event
> creation and outbox enqueue remain available, but that does not provide working cross-peer
> ledger synchronization. The retained remote-event subscription methods are compatibility
> surfaces with no producer in v1.

## Architecture

```
┌─────────────────────────────────────────────────┐
│  5. Facade (SovereignLedger)                     │  Pairing, re-keying, backup
├─────────────────────────────────────────────────┤
│  4. Transport Layer                              │  Nostr (primary) + WebRTC (optional)
├─────────────────────────────────────────────────┤
│  3. Ledger Engine                                │  Hash chain, vector clocks, merge
├─────────────────────────────────────────────────┤
│  2. Storage Layer                                │  Memory (ephemeral) / IndexedDB
├─────────────────────────────────────────────────┤
│  1. Crypto Layer                                 │  Ed25519, SPAKE2, Shamir, ChaCha20
└─────────────────────────────────────────────────┘
```

## Quick Start

```js
import {
  SovereignLedger, LedgerConfig,
  MemoryLedgerStore, MemoryPeerStore, MemoryKeyStore, MemoryOutboxStore,
} from 'styx-js';

const ledger = new SovereignLedger({
  config: new LedgerConfig({
    relayUrls: ['wss://nos.lol', 'wss://relay.snort.social'],
  }),
  ledgerStore: new MemoryLedgerStore(),
  peerStore:   new MemoryPeerStore(),
  keyStore:    new MemoryKeyStore(),
  outboxStore: new MemoryOutboxStore(),
});

await ledger.initialize();
// State: 'unpaired'
```

## Pairing

These are historical `SovereignLedger` reference surfaces, not `StyxChat` MLS invitations or a qualified complete peer-authentication flow. The facade's `startRemotePairing` only generates or echoes a local mnemonic string, without validating supplied input or starting a responder exchange. The application must separately orchestrate `RemotePairingService` message exchange over its own channel and peer-key exchange; a local `ready` state is not proof of complete peer authentication or operational connectivity.

### QR (local)

```js
// Device A generates QR data
const qrData = await ledger.generatePairingQr();
// → JSON: {"pk":"hex...","n":"base64...","r":["wss://..."]}

// Device B processes scanned QR
const result = await ledger.processPairingQr(qrPayload);
if (result.isValid) {
  await ledger.confirmPairing({
    peerPublicKey: result.peerPublicKey,
    peerAlias: 'Alice',
  });
}
```

### Remote (mnemonic + SPAKE2 + Double Check)

```js
// Device A — initiator
const mnemonic = await ledger.startRemotePairing();
// → "abandon ability able about above absent"
// Share this verbally with Device B

// Device B — responder
await ledger.startRemotePairing('abandon ability able about above absent');

// Requires separate service exchange before a display code is available
const code = await ledger.getDoubleCheckCode();
// → "483 291"

// After verbal confirmation
await ledger.confirmPairing({ peerPublicKey: peerHex, peerAlias: 'Bob' });
// State: 'ready'
```

## Local Event Creation (Remote Admission Disabled)

```js
await ledger.sendMessage({
  payload: new TextEncoder().encode(JSON.stringify({
    type: 'text', text: 'Hello from Styx!',
  })),
});
```

The call above creates, persists, emits, and may enqueue a **local** event. Updated v1 peers reject
recognized inbound ledger events, so this is not a working send/receive example. Do not use
`eventStream.onRemoteEvents` for peer synchronization: it is retained for API compatibility but is
intentionally inert until separately approved authenticated admission and bootstrap/backfill work
lands.

## Privacy Model

| Transport | Peer sees your IP? | Relay sees your IP? | Relay reads content? |
|-----------|:------------------:|:-------------------:|:--------------------:|
| **Nostr relay** | No | Yes | No (E2E encrypted) |
| **Nostr + Tor** | Unavailable in this SDK | Unavailable in this SDK | No routing or anonymity qualification |
| **WebRTC direct** | Yes | N/A | N/A |
| **WebRTC via TURN** | No | TURN sees IP | No |

Styx uses **Nostr as the primary transport** — messages are encrypted with ChaCha20-Poly1305 before leaving the browser. A relay cannot read the message plaintext, but it can observe connection, sender/recipient-routing, timing, frequency, and ciphertext-size metadata exposed by the current transport. Peers do not receive each other's IP address through the relay path.

WebRTC is an optional low-latency channel where both peers accept the IP visibility tradeoff.

## Storage Modes

| Mode | Store Classes | Persistence | Use Case |
|------|-------------|-------------|----------|
| Ephemeral | `Memory*Store` | Tab lifetime | Disposable chats |
| Persistent | `IndexedDB*Store` | Browser storage | Long-term ledgers |

## Transport Hierarchy

1. **Nostr relays** — Primary channel, E2E encrypted, with no direct peer IP disclosure through the relay path
2. **WebRTC DataChannel** — Optional direct P2P for low-latency use cases

Events are signed with NIP-01 schnorr/secp256k1 for relay acceptance. The reference transport uses ChaCha20-Poly1305 with a 12-byte nonce. Shared primitive names and nonce length do not establish cross-stack ciphertext interoperability with Dart.

These transport capabilities do not override the v1 ledger containment above: transport delivery
can occur while the receiving facade still rejects the event before ledger admission.

## Dart ↔ JS ledger-vector interoperability

The JavaScript ledger shares selected application-level formats with the Dart reference
implementation, verified by 22 test vectors. This does not make the JavaScript MLS chat
cryptographically interoperable with the Dart ledger.

| Area | Compatible |
|------|:----------:|
| Ed25519 keypair derivation | ✓ |
| Ed25519 signature cross-verification | ✓ |
| SHA-256 hash / chainHash / compositeHash | ✓ |
| HLC canonical format and bytes | ✓ |
| Vector clock serialization | ✓ |
| Event hash computation | ✓ |
| Shamir share reconstruction + serialization | ✓ |
| QR pairing payload (JSON format) | ✓ |
| Double Check 6-digit code | ✓ |
| SPAKE2 password derivation | ✓ |

Test vectors are generated by the Dart implementation (`test_integration/bin/generate_vectors.dart`) and verified in JS (`test/interop/dart-compat.test.js`).

## Testing

### Test Commands

```bash
npm test                    # All Jest tests (431 tests, 26 suites)
npm run test:unit           # Unit tests only (no Docker needed)
npm run test:relay          # Start strfry + Nostr relay integration tests
npm run test:relay:down     # Stop strfry container
npm run test:webrtc         # Playwright WebRTC tests (Chromium + Firefox)
npm run test:webrtc:manual  # Manual WebRTC test page (http://localhost:3456)
```

### Test Suite Overview

| Suite | Tests | Framework | What it verifies |
|-------|------:|-----------|------------------|
| **Crypto** (9 files) | 103 | Jest | Identity, hashing, signing, DH, HKDF, encryption, SPAKE2, Shamir, mnemonic |
| **Ledger** (8 files) | 82 | Jest | Events, vector clocks, HLC, event factory, chain validation, fork/merge, pruning |
| **Storage** | 24 | Jest | All 4 memory stores (ledger, peer, outbox, key) |
| **Transport** (2 files) | 43 | Jest | TransportMessage, failover, outbox worker, NostrTransport, RelayPool (mock) |
| **Pairing** | — | Jest | Historical TrustStore, QR and local remote-pairing helper coverage; not a qualified complete peer-authentication flow |
| **Facade** | 20 | Jest | SovereignLedger lifecycle, events, history, backup, pruning |
| **Utils** | 30 | Jest | Hex, base64, concat, constant-time compare, EventEmitter |
| **E2E Integration** | 5 | Jest | Two-peer flow, Shamir backup, chain validation, identity persistence |
| **Nostr Relay** | 13 | Jest + Docker | Real strfry relay: connect, publish, subscribe, NIP-01 signing, message round-trip |
| **Interop Dart ↔ JS** | 22 | Jest | Cross-platform test vectors from Dart implementation |
| **WebRTC same-browser** | 16 | Playwright | DataChannel on Chromium and Firefox (connect, send, receive, disconnect, ordering) |
| **WebRTC cross-browser** | 1 | Playwright | Chromium ↔ Firefox message round-trip |
| **Total** | **377+** | | |

### Coverage

```
All files         | 92.2% Stmts | 78.2% Branch | 94.8% Funcs | 92.8% Lines
src/crypto/       | 93.9%       | 84.4%        | 96.4%       | 95.3%
src/ledger/       | 97.9%       | 90.2%        | 96.8%       | 98.2%
src/storage/      | 100%        | 82.1%        | 100%        | 100%
src/transport/    | 94.1%       | 80.0%        | 95.1%       | 95.8%
src/pairing/      | 99.0%       | 77.8%        | 100%        | 99.0%
```

### Docker Prerequisites

For Nostr relay integration tests:

```bash
docker compose -f docker-compose.test.yml up -d   # Start strfry relay on port 17777
npm run test:relay                                  # Run integration tests
docker compose -f docker-compose.test.yml down      # Stop relay
```

### Manual Test Pages

Interactive demos for browser-to-browser testing:

| URL | Description |
|-----|-------------|
| `http://localhost:3456` | WebRTC with WebSocket signaling server |
| `http://localhost:3456/nostr` | WebRTC with Nostr relay signaling (strfry Docker) |
| `http://localhost:3456/chat` | Experimental E2E chat via Nostr relay (no direct WebRTC peer connection) |

Start the test server: `npm run test:webrtc:manual`

The `/chat` page is an experimental reference demo: messages are encrypted with
ChaCha20-Poly1305, signed with Schnorr/secp256k1, and relayed via Nostr. This is intended to keep
message plaintext from the relay when endpoints, keys, and delivered code are trustworthy; the
relay still observes the transport metadata described above. This demo is not a production-security
or metadata-anonymity claim.

A WebSocket sniffer is included to inspect traffic:
```bash
node test/webrtc/manual/sniffer.js    # Proxy on :17888, forwards to relay
```

## Feature Coverage vs Styx Dart

| Feature | Styx Dart | Styx.js | Cross-platform | Notes |
|---------|:---------:|:-------:|:--------------:|-------|
| Ed25519 identity | ✓ | ✓ | ✓ | Verified: same keypair, cross-signature verification |
| Hash chain (SHA-256) | ✓ | ✓ | ✓ | chainHash, compositeHash identical |
| Vector clocks | ✓ | ✓ | ✓ | toBytes, toJSON, increment, merge identical |
| HLC timestamps | ✓ | ✓ | ✓ | Decimal counter format, canonical string compatible |
| QR pairing helpers | Reference | Reference | Format only | Legacy JSON format `{"pk","n","r"}`; not a qualified complete authentication flow |
| Remote pairing (SPAKE2) helpers | Reference | Reference | Not qualified | Experimental operations, not a complete authenticated-pairing guarantee |
| Double Check codes | Reference | Reference | Format only | `styx-double-check-v1` suffix and 3-byte display-code helper; matching codes alone are not complete peer authentication |
| Nostr transport | ✓ | ✓ | — | NIP-01 schnorr signing, round-trip verified with strfry |
| WebRTC transport | — | ✓ | — | Tested with Chromium + Firefox via Playwright |
| Email transport | ✓ | — | — | Not applicable in browser |
| Tor routing | Unavailable | Unavailable | — | Dart opt-ins and wrapper connect/send reject unconditionally; the browser SDK provides no Tor routing |
| Logical payload removal | Reference | Disabled in v1 | — | Dart reference pruning is not legal compliance or erasure of replicas, backups or recipients' copies |
| Retention policies | ✓ | ✓ | — | Time-based expiry with type filters |
| Shamir backup | ✓ | ✓ | ✓ | GF(256), `styx-share-v1:index:base64` format |
| Re-keying | ✓ | ✓ | — | REKEY blessing event creation |
| Fork detection + merge | ✓ | ✓ | — | Deterministic ordering by VC total, then pubkey |
| Push Bridge (FCM/APNs) | Scaffold | — | — | Supplied Go main has memory registrations, no relay client and a logging-only sender; Node/Web Push is a separate stateful companion |
| ChaCha20-Poly1305 | ✓ | ✓ | Not qualified | A shared primitive and 12-byte nonce do not establish cross-stack ciphertext interoperability |
| IndexedDB persistence | — | ✓ | — | Browser-only, not tested in Node.js |
| In-memory (ephemeral) | — | ✓ | — | 24 tests, all 4 stores covered |
| Selected Dart ↔ JS vectors | — | — | Vector evidence only | 22 selected vectors; not full ciphertext, pairing or cross-peer interoperability |

## Dependencies

- `@noble/ed25519` — Ed25519 signatures
- `@noble/curves` — P-256 (SPAKE2), X25519 (DH), secp256k1 (Nostr NIP-01)
- `@noble/hashes` — SHA-256, SHA-512, HKDF, HMAC, PBKDF2
- `@noble/ciphers` — ChaCha20-Poly1305

These are separately maintained third-party components. Any review or audit of an upstream
dependency does not constitute a security audit of Styx.

## Project Structure

```
styx-js/
├── src/
│   ├── index.js                     # Main barrel export
│   ├── utils.js                     # Shared utilities + EventEmitter
│   ├── crypto/
│   │   ├── identity.js              # Ed25519 keypair management
│   │   ├── hasher.js                # SHA-256 hashing
│   │   ├── signer.js                # Ed25519 sign/verify
│   │   ├── key-exchange.js          # X25519 DH + Ed→X25519 conversion
│   │   ├── key-derivation.js        # HKDF directional keys (styx-send-/styx-recv-)
│   │   ├── encryption.js            # ChaCha20-Poly1305 (12-byte nonce)
│   │   ├── spake2.js                # Legacy SPAKE2 on P-256; no complete cross-stack pairing qualification
│   │   ├── shamir.js                # Shamir SSS GF(256), styx-share-v1 format
│   │   └── mnemonic.js              # BIP-39, PBKDF2-SHA512, Double Check
│   ├── ledger/
│   │   ├── event.js                 # Event types + LedgerEvent
│   │   ├── vector-clock.js          # 2-element vector clock
│   │   ├── hlc.js                   # Hybrid Logical Clock (decimal counter)
│   │   ├── event-factory.js         # Signed event creation
│   │   ├── chain-validator.js       # Chain integrity checks
│   │   ├── fork-merge.js            # Fork detection + deterministic merge
│   │   ├── pruning.js               # Disabled legacy-v1 pruning + retention helpers
│   │   └── ledger-service.js        # High-level ledger facade
│   ├── storage/
│   │   ├── store-interface.js       # Abstract interfaces (4 stores)
│   │   ├── memory-store.js          # In-memory (ephemeral)
│   │   └── indexeddb-store.js       # IndexedDB (persistent, browser-only)
│   ├── transport/
│   │   ├── transport-interface.js   # Abstract interface + TransportMessage
│   │   ├── webrtc-transport.js      # WebRTC DataChannel
│   │   ├── nostr-transport.js       # Nostr relay + NIP-01 schnorr signing
│   │   └── failover.js              # Multi-transport failover + outbox worker
│   ├── pairing/
│   │   └── trust-store.js           # Trust store + QR/Remote pairing
│   └── facade/
│       └── sovereign-ledger.js      # Main entry point
├── test/
│   ├── setup.js                     # Shared test helpers
│   ├── utils.test.js
│   ├── crypto/                      # 9 test files
│   ├── ledger/                      # 8 test files
│   ├── storage/
│   ├── transport/                   # Mock + Nostr transport tests
│   ├── pairing/
│   ├── facade/
│   ├── integration/
│   │   ├── e2e.test.js              # Cross-module E2E tests
│   │   └── nostr-relay.test.js      # Real strfry relay tests
│   ├── interop/
│   │   ├── dart_vectors.json        # Test vectors from Dart
│   │   └── dart-compat.test.js      # Cross-platform verification
│   └── webrtc/
│       ├── peer.html                # Playwright test page
│       ├── webrtc.spec.js           # Same-browser Playwright tests
│       ├── webrtc-cross-browser.spec.js  # Cross-browser tests
│       └── manual/
│           ├── server.js            # HTTP + WS signaling server
│           ├── sniffer.js           # WebSocket traffic inspector
│           ├── index.html           # WebRTC manual test (WS signaling)
│           ├── nostr-signaling.html # WebRTC manual test (Nostr signaling)
│           └── nostr-chat.html      # E2E encrypted chat (Nostr only)
├── docker-compose.test.yml          # strfry Nostr relay for testing
├── strfry.conf                      # strfry configuration
├── jest.config.js
├── playwright.config.js
├── examples/
│   └── secure-chat.js
└── package.json
```

## License

Styx-authored software and documentation in this subtree are licensed
[`AGPL-3.0-or-later`](../LICENSE) by default. Separately licensed vendored and third-party material
retains its upstream terms; consult [`LICENSING.md`](../LICENSING.md),
[`REUSE.toml`](../REUSE.toml), and
[`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for the authoritative path-by-path mapping.
Separate commercial terms may be available from the copyright holder. External code
contributions remain paused under [`CONTRIBUTING.md`](../CONTRIBUTING.md).
