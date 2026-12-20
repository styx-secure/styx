# M3 early-lane public SDK interface contract

Status: normative candidate for card `C-SDK` of the M3 early lane. It is experimental and versioned, and it makes no stability promise to third parties. Dependent implementation stays blocked until the owner hash-ratifies the SHA-256 of this exact file and every other `beforeImplementation` gate of the M3 scope record is met.

## 1. Scope and boundaries

This document defines the public JavaScript interface of the early-lane SDK: its entry points, its closed result and error codes, its delivery-state enumeration, the ports through which storage, session and signing/identity capabilities are injected, its versioning, and the exact imports allowed to the modules that implement it. **MUST**, **MUST NOT** and **REJECT** are normative.

It is a JavaScript runtime-profile API under Section 9 item 5 of `docs/protocol/protocol-hardening-plan.md`, authorized by the owner act in Issue #400 §2(a). It is not the item-2 language-neutral application-core interface, it is not the M2 internal session adapter API (`docs/architecture/m2/adapter-contract.md` on `m2/integration`), and it is not protocol authority. Nothing here selects a Styx protocol semantic, a Marmot or Nostr envelope standard, or a normative wire or persisted format.

The interface is consumed only inside the repository: by lane tests, by the synthetic-only preview once that is separately authorized, and by later lane cards. This documentation change does not change `styx-js/package.json` or its `exports` map. Section 9 specifies the two subpaths a separately authorized implementation must add; it authorizes no package publication here. `styx-js/src/index.js` does not re-export the SDK.

Delivery behaviour behind this interface (queue transitions, retransmission and backoff bounds, receipts and acknowledgements, duplicate handling, per-relay timeouts and the meaning of each per-relay outcome) is fixed by the separate delivery-layer contract `C-DLV` (`docs/architecture/m3/delivery-layer.md`). `C-DLV` MUST NOT add, remove or rename an entry point, configuration field, method, result code, delivery state, transition, per-relay outcome, public SDK event kind or public SDK event field (§7), port method, outer bound or allowed import defined here; any such change needs a new hash-ratified version of this document. This boundary covers only the public SDK surface seen by a consumer. SDK-internal structures behind it (on-wire message identifiers, receipts, acknowledgements, Nostr event kinds and tags, and the fields of internal records) are owned entirely by `C-DLV` and are not frozen here; the public §7 events are SDK callback objects, not on-wire event kinds.

M3-INVITE #525 adds caller-port invitation orchestration only. The identity port, not the SDK, constructs and reverses the NIP-59 layers (kind 13 seal and kind 1059 wrap, NIP-44 v2); the session port supplies every MLS operation. Experimental kinds 4743 and 4744 are SDK-internal and versioned, not Marmot kinds or compatibility. The SDK implements neither construction. The single real-engine test exception of §8 does not authorize product wiring.

## 2. Outer bounds inherited from #400

These bounds are part of the interface. No value, state or event defined here claims more than they allow.

1. **Finite attempts and deadline.** Every outbound item has a finite attempt count and a finite deadline. When either is exhausted without the item's success state, the item reaches a terminal failed state. There is no unbounded retransmission.
2. **No exactly-once, ordering or cross-restart guarantee.** A message may be received zero, one or more times, and in any order relative to other messages. Nothing persists or resumes across process restarts. This is the default and stays in force without `ports.receiveState`. The only exception is the conditional durable-receive exception of §8.5: with `ports.receiveState` configured, every admitted inbound kind-4741 event whose `stage` has completed durably stays recoverable locally across stop, restart and crash; no event id whose outcome was durably committed is passed to MLS processing again (an attempt that was not committed may be repeated on the previous authoritative state, in the same run or after restart); and every committed application result is redelivered until it is acknowledged. Before `stage` completes, recovery still depends on the relays. The exception rests on caller semantics the SDK cannot verify (§8.2, §8.5), resumes no outbound item, and adds no completeness, global ordering or exactly-once claim for application effects.
3. **Relay acceptance is not recipient receipt.** `RELAY_ACCEPTED` and `RELAY_ACCEPTED_AWAITING_RECEIPT` mean only that at least one relay acknowledged the publication. `RECIPIENT_RECEIPT_RECEIVED` means only that a receipt attributed to the recipient identity was received and validated as `C-DLV` specifies. Neither proves that a person read the message.
4. **Process lifetime only.** Delivery guarantees hold only within one process lifetime. On an explicit, orderly `shutdown()`, every non-terminal item is reported as `LOST_ON_SHUTDOWN`. After a crash or abrupt termination nothing is reported and nothing is recovered; no claim is made for that case. The sole exception is the inbound receive state recovered under the conditional durable-receive exception of bound 2.
5. **No normative wire format.** Any on-wire structure the SDK produces or consumes (message identifier, receipt, acknowledgement, event kind or tag) is SDK-internal, experimental and versioned with `sdkWireVersion`, independently of `sdkInterfaceVersion`. It is not normative. Using the allowed transport exports with the event formats they already produce selects no new semantic.
6. **Relay URLs are injected only.** Relay endpoints reach the SDK only through `config.relays`. No module under `styx-js/src/sdk/**` contains a relay URL literal, a relay host name, a default relay list or a fallback relay. Hosts are limited by §4.1 and reach the SDK only through caller configuration.

The SDK makes no confidentiality, integrity, authenticity, identity-hiding, unlinkability, padding, timing or metadata-protection claim of its own. Payload protection is exactly what the injected session port provides, and the SDK does not inspect or attest it. Relays and network observers see public keys, timing, sizes and network metadata.

### 2.1 G3 managed archive containment (Issue #599)

This qualification takes precedence over ordinary checkpoint/resume language in this
contract for the shipped M3 MLS engine, chat and reference receive adapter. Every generic
opening of persisted MLS state, including a current, authenticated, orderly checkpoint,
returns `ARCHIVE_ONLY`. There is no ordinary trusted resume, activation token or transition
back to live authority. Already archived plaintext and checked public metadata remain
readable; pending MLS input and owed receipts stay unprocessed. Archive writes, including
`ack`, `receiptDone` and cursor commits, are refused after reopening.

Fresh `MlsEngine.create` authority remains live only within its current runtime. Welcome
validation and candidate decryption use synchronous, private copies of that exact live
engine through `validateWelcome` and `previewApplication`; neither takes caller-supplied
serialized state or returns a handle. After durable candidate commit the reference adapter
reapplies the input on its original authority. Reapplication failure or state mismatch
permanently contains the adapter; a generic restored candidate never becomes live.

Managed containment is a monotonic latch by object identity. Wrappers MUST propagate it
with `linkContainment(wrapper, source)`; copying a boolean, supplying a fresh signer or
creating a new SDK client cannot grant authority. Public SDK `send`, `publishKeyPackage`,
`invite` and `acceptInvite` return the existing `E_SDK_SESSION_FAILED` envelope before
emission effects when their managed ports are contained. Existing stopped/not-configured
precedence remains applicable. Independent receipt paths, including shutdown and loaded
`receiptsDue`, emit nothing and do not consume the durable obligation. Recheck containment
after awaited/untrusted calls before the next ratchet, RNG, signer or output effect.

Independent caller-owned implementations remain trusted caller code outside this attested
capability boundary. Their flags/callbacks do not attest freshness, and the SDK does not
qualify ports that hide restored state, raw/provider/signing handles or fail to propagate
managed revocation. The earlier conditional durable-receive semantics describe those caller
obligations; they do not establish cross-restart MLS liveness for the shipped adapter.

Persisted product formats contain no independently verified full-output replay authority.
Ciphertext, hashes, committed flags, authenticated storage and `receiptsDue` cannot authorize
replay or a fresh outer envelope. Only an already-constructed complete event retained by a
live in-memory delivery attempt can retry, byte-identically under the existing attempt and
expiry checks, with no new MLS encryption, signature, nonce, timestamp or receipt.

This containment is experimental. It does not detect rollback, erase backup keys, fence
clones, repair nonces, qualify whole-runtime/RNG rollback or sandbox raw imports and hostile
same-realm code. Historical raw-fixture proofs remain historical. No public interface or
wire version, result/event enumeration, envelope or stored schema changes in G3.

## 3. Versioning

- The exact interface version string is `styx-m3-sdk/0.4.0-experimental`. It is exported as the constant `SDK_INTERFACE_VERSION`. It replaces `styx-m3-sdk/0.3.1-experimental` (M3-RECEIVE-1, #556 and #557); a configuration carrying the older string returns `E_SDK_UNSUPPORTED_VERSION`.
- Independently, `SDK_WIRE_VERSION` is `styx-m3-sdk/0.3.0-experimental`, exported by `wire-version.js` and re-exported by the public module. It alone is written/checked in every `v` tag of kinds 4741, 4742, 4743 and the 4744 Welcome rumor. Kinds 1059 and 13 are unchanged and carry no new `v` tag. This preserves the existing experimental 0.3.0 wire; it is not a protocol interoperability claim. Interface 0.4.0 changes no kind, tag, field, content or bound on the wire.
- `createStyxClient(config)` requires `config.interfaceVersion` to equal exactly one member of the closed version set of this section (byte-for-byte, case-sensitive). Any other value, including a missing one, returns `E_SDK_UNSUPPORTED_VERSION` and creates no client. There is no negotiation, range, downgrade or fallback, and the version a client was created with governs its version-dependent rules (§4.4, §5.4).
- The version is experimental. It carries no stability, compatibility or deprecation promise to third parties before a later owner act. Any change to an entry point, field, code, state, event kind, port method, bound inherited from §2 or allowed import requires a new hash-ratified version of this document with a new version string.
- SDK-internal on-wire structures carry or are keyed by `SDK_WIRE_VERSION`, not `SDK_INTERFACE_VERSION`, as `C-DLV` specifies; an inbound delivery structure from any other wire version is not interpreted: it emits `INBOUND_DISCARDED` with `E_SDK_INBOUND_INVALID` and nothing else. Invitation candidates on their independent subscriptions are instead ignored without an event (§4.2).

- **Interface 0.5.0 and the closed version set.** The closed set of interface versions the SDK
  recognises is exactly `styx-m3-sdk/0.4.0-experimental` and `styx-m3-sdk/0.5.0-experimental`. It is
  exported as the frozen array `SDK_SUPPORTED_INTERFACE_VERSIONS`; no other string is a member.
  `SDK_INTERFACE_VERSION` remains `styx-m3-sdk/0.4.0-experimental`. Only the optional `version`
  argument of `isKnownResultCode` defaults to that value; `config.interfaceVersion` is always
  mandatory. Interface 0.5.0 admits the Tor profile of §4.4; 0.4.0 forbids it.
  `SDK_WIRE_VERSION` remains `styx-m3-sdk/0.3.0-experimental`, and interface 0.5.0 changes no kind,
  tag, field, content or bound on the wire.
- **`isKnownResultCode(code, version)`.** The predicate gains one optional parameter with the
  historical default: `isKnownResultCode(code, version = 'styx-m3-sdk/0.4.0-experimental')`. Every
  historical one-argument call therefore keeps its existing meaning byte for byte; the second argument is the only new input, and a two-argument call naming a string outside the closed version set returns `false` for every code, including a code of 0.4.0. With `version` equal to
  `styx-m3-sdk/0.5.0-experimental` it answers for that version's code set (§5.4); with a string that
  is not a member of `SDK_SUPPORTED_INTERFACE_VERSIONS` it returns `false` for every `code`,
  including a code of 0.4.0, and never throws. It remains the only export that returns no result
  envelope.
- **No Tor timing default.** A Tor-profile
  configuration that omits any of the four timing fields of §4.4 is rejected, never completed from a
  default, and no component of the SDK substitutes one.

## 4. Entry points

The single public module is `styx-js/src/sdk/index.js` (card `I-SDK`). It exports exactly these names and nothing else:

| Export | Kind | Purpose |
| --- | --- | --- |
| `SDK_INTERFACE_VERSION` | frozen string constant | §3. |
| `SDK_WIRE_VERSION` | frozen string constant | Independent experimental wire tag value (§3). |
| `SDK_SUPPORTED_INTERFACE_VERSIONS` | frozen array of strings | The closed set of interface versions of §3: `styx-m3-sdk/0.4.0-experimental` and `styx-m3-sdk/0.5.0-experimental`. |
| `SdkResultCode` | frozen object, code → code | The closed set of §5. |
| `DeliveryState` | frozen object, state → state | The closed set of §6. |
| `RelayOutcome` | frozen object, outcome → outcome | The closed set of §6.3. |
| `ClientState` | frozen object, state → state | `CREATED`, `RUNNING`, `STOPPED`. |
| `SdkEventKind` | frozen object, kind → kind | The closed set of §7. |
| `isKnownResultCode(code, version?)` | pure predicate | Returns the boolean `true` only for a member of the code set of the named version and `false` for every other value (§3). It is the only export that returns no result envelope, and it never throws. |
| `createStyxClient(config)` | function | §4.1. |

`styx-js/src/sdk/client.js` holds the client implementation and is not imported by consumers directly.

### 4.1 `createStyxClient(config)`

Synchronous. Returns a result envelope (§5.1) for every input value, including `undefined`, `null` and non-objects (which return `E_SDK_INVALID_CONFIG`); it never throws. On success `value` is a client object in state `CREATED`; nothing is connected, scheduled or stored yet.

`config` is a closed plain object. Unknown fields REJECT with `E_SDK_INVALID_CONFIG`.

| Field | Required | Type and rule |
| --- | --- | --- |
| `interfaceVersion` | yes | exactly one member of the closed version set of §3 (`SDK_SUPPORTED_INTERFACE_VERSIONS`). |
| `relays` | yes | array of 1 to 16 distinct strings. In DIRECT, each is either a syntactically valid absolute `ws:` or `wss:` URL with no userinfo and no fragment whose host is a loopback IP literal (IPv4 in the loopback block or the IPv6 loopback address), under the unchanged I-SDK RFC 3986 loopback rule, or an allowlisted remote URL under the rule below, subject to the onion refusal of §4.6. Accepted DIRECT strings and order are preserved unchanged. In Tor, §4.6 supplies the onion syntax, canonical endpoint identity and duplicate rule; configured order is preserved. Validation codes and precedence are fixed below and in §5.5. |
| `publicRelayHosts` | no | DIRECT only: array of 1 to 16 pairwise distinct host-name strings under the exact ASCII rule below; absent means no DIRECT remote relay is allowed and present `undefined` is invalid. In Tor the key MUST be absent and §4.6 alone governs remote onion endpoints. |
| `ports` | yes | closed object `{ storage, session, identity, receiveState? }`; `storage`, `session` and `identity` are required and must expose their required methods of §8 as functions. The optional invitation group comprises all five session/identity methods of §8.2–§8.3 or none; any partial or non-function group REJECTs with `E_SDK_INVALID_CONFIG`. Without the group, every invitation method returns `E_SDK_NOT_CONFIGURED` in `RUNNING` without calling a port. The optional `receiveState` port (§8.5) is an object or function exposing all seven methods of §8.5 as functions, and when it is present the session port must also expose `openCandidate` and `isKnownSender` (§8.2) as functions; a `receiveState` that is `null` or a primitive, or that lacks any of its seven methods as a function, REJECTs with `E_SDK_INVALID_CONFIG`, as does a missing session method. |
| `receive` | no | allowed only with `ports.receiveState`; otherwise `E_SDK_INVALID_CONFIG`. A closed plain object whose optional fields are positive safe integers at most their maximum: `maxPending` (default 4 096, maximum 65 536), `maxUnacknowledged` (default 4 096, maximum 65 536), `maxSeen` (default 1 048 576, maximum 16 777 216), `maxStoredBytes` (default 268 435 456, maximum 4 294 967 296). An absent field takes its default; an unknown field, `0`, a negative, non-integer or out-of-bound value REJECTs with `E_SDK_INVALID_CONFIG`. The quotas apply as §8.5 states. |
| `clock` | no | closed object `{ now, setTimer, clearTimer }` (§8.4). Absent means the built-in `Date.now`, `setTimeout` and `clearTimeout`. |
| `random` | no | closed object `{ nextUint32 }` (§8.4). Absent means the built-in `crypto.getRandomValues`. |
| `delivery` | no in DIRECT; required in Tor | closed object `{ maxAttempts, deadlineMs, perRelayTimeoutMs, receiptMode }`. Each numeric field is a positive safe integer within the selected profile's `C-DLV` bounds; `receiptMode` is `RECIPIENT_RECEIPT` or `RELAY_ACCEPTANCE_ONLY`. Only DIRECT supplies the numeric defaults for absent fields. In Tor all three numeric fields are explicit; `receiptMode` retains its existing default in both profiles. `Infinity`, `NaN`, `0`, negatives, non-integers and out-of-bound values REJECT. |
| `transport` | no | closed object `{ profile, socketFactory?, connectTimeoutMs? }` (§4.4). Absent means the historical direct profile with the host `WebSocket` and no factory. `profile` is mandatory when `transport` is present and is exactly `DIRECT` or `TOR_SOCKS5_ONION`; any other value REJECTs with `E_SDK_INVALID_CONFIG` before the factory is read. `socketFactory` is mandatory in the Tor profile and optional in the direct profile. `transport` is admitted by interface 0.5.0 only: a client created with `styx-m3-sdk/0.4.0-experimental` REJECTs a present `transport` with `E_SDK_INVALID_CONFIG`. In the Tor profile the four timing fields `connectTimeoutMs`, `perRelayTimeoutMs`, `maxAttempts` and `deadlineMs` are mandatory and explicit, `publicRelayHosts` MUST be absent, and a syntactically valid relay the profile forbids REJECTs with `E_SDK_PROFILE_VIOLATION`. |

The DIRECT-only `publicRelayHosts` host-name rule is: 1–253 characters, at least two labels separated by single dots, no leading or trailing dot; each label has 1–63 characters from lowercase ASCII `a`–`z`, `0`–`9` and `-`, neither starting nor ending with `-`. The last label matches neither `^[0-9]+$` nor `^0x[0-9a-f]*$` (no WHATWG ends-in-a-number IPv4 reading; `0xzz` remains a label). Uppercase, non-ASCII, `%`, `_`, `:` and every other character REJECT; nothing is normalised. Internationalised names use their ASCII `xn--` form.

In DIRECT only, a remote relay URL requires scheme `wss`, compared case-insensitively (RFC 3986 §3.1), an authority consisting of exactly an RFC 3986 reg-name host whose ASCII-lowercased form equals a `publicRelayHosts` entry byte for byte, an empty path or exactly `/`, and no query or fragment. No userinfo or colon is allowed in that authority: an empty port, explicit `:443` and every other explicit port REJECT; default 443 (RFC 6455) is used. Non-loopback `ws:` and non-loopback IP literals always REJECT. Loopback parsing is unchanged, including its existing path, query and port rules. The lifting is authorized only by the public relays act #317 comments `6316724633` and `6316738209`, adopted by current scope replacement4 #400/6426737491 and M3-PUBLIC-RELAYS #522 approval #400/6489853937; it is not a DNS, TLS or deployment assurance.

**Configuration validation precedence.** Validation is total and precedes entropy acquisition,
port calls, timers and networking. A non-plain input is `E_SDK_INVALID_CONFIG`; for a plain object,
a missing or unsupported `interfaceVersion` is `E_SDK_UNSUPPORTED_VERSION` before optional fields
are inspected. Next, malformed configuration is `E_SDK_INVALID_CONFIG`: unknown fields (including
any `transport` in 0.4.0), an unknown profile (checked before reading the factory), an invalid
factory shape, omitted/invalid timings or cross-field constraints, malformed URL syntax or a failed
Tor onion encoding/version/checksum check. DIRECT onion refusal uses the suffix rule of §4.6,
not Tor checksum validation. For Tor, a present `publicRelayHosts` key is reserved for
the following profile check, regardless of its value; it is not first validated as a DIRECT list.
After those checks, a forbidden destination or that present Tor allowlist key is
`E_SDK_PROFILE_VIOLATION` in 0.5.0; DIRECT onion refusal in 0.4.0 remains
`E_SDK_INVALID_CONFIG`. Thus a malformed configuration takes precedence over a simultaneous
profile violation. Internal creation faults, including unavailable secure entropy or cancellation
globals, return `E_SDK_INVALID_CONFIG` (§5.3). No partially constructed client is ever returned.

**URL refusal classification.** After the version and other malformed-configuration checks above,
the following exact classes apply. The generic terms “malformed” and “forbidden” do not override
this table. In 0.4.0 every URL outside the DIRECT admission rule returns `E_SDK_INVALID_CONFIG`.
In 0.5.0 (including DIRECT selected by absent `transport`):

| Profile / URL class | Creation result |
|---|---|
| Either: URL parsing failure, scheme other than `ws`/`wss`, userinfo or fragment | `E_SDK_INVALID_CONFIG` |
| DIRECT remote hostname: disallowed path or query under §4.1 | `E_SDK_INVALID_CONFIG` |
| DIRECT: otherwise syntactically valid non-loopback `ws`, non-loopback IP literal, hostname absent from the allowlist, or any explicit port on a remote hostname | `E_SDK_PROFILE_VIOLATION` |
| DIRECT: host satisfying §4.6's onion-suffix refusal | `E_SDK_PROFILE_VIOLATION` |
| Tor: non-lowercase or unsupported scheme, path (including a trailing slash), query, empty/zero-padded/out-of-range explicit port, or failed `.onion` encoding/version/checksum rule | `E_SDK_INVALID_CONFIG` |
| Tor: otherwise syntactically valid loopback, IP literal or non-onion DNS destination | `E_SDK_PROFILE_VIOLATION` |

DIRECT loopback retains its existing admitted path/query/port forms. A Tor `publicRelayHosts` key,
regardless of value, is a profile violation after malformed checks. Multiple failures follow the
stated precedence: a malformed class wins over a simultaneous destination/profile violation.
Every other malformed relay value outside these admission rules is `E_SDK_INVALID_CONFIG`.

### 4.2 Client methods

Every method below is asynchronous and **always resolves** to a result envelope (§5.1); it never rejects and never throws, including for invalid arguments, port failures and internal faults. Every argument object is closed; unknown fields REJECT with `E_SDK_INVALID_ARGUMENT`.

| Method | Allowed client state | Success `value` | Effect |
| --- | --- | --- | --- |
| `start()` | `CREATED` | `{ clientState: 'RUNNING', connectedRelays }` | Checks that storage is empty, connects and subscribes as `C-DLV` §5 specifies. The connection phase lasts one `perRelayTimeoutMs` on the configured clock with a same-delay host backstop; port calls and failed-start cleanup are bounded separately by `C-DLV` §3 and §5.5. `connectedRelays` is the immutable count at phase end. One or more connected relays means success. With zero, a 0.5.0 factory client returns `E_SDK_TRANSPORT_UNAVAILABLE` only when every initial endpoint result is transport-class; a mixed, unknown or still-connecting result gives `E_SDK_NO_RELAY_AVAILABLE` (§5.5). Without a factory, zero connections retains the historical code. With `ports.receiveState`, after `getPublicKey()` and before relay connection, `start()` calls `load` once and runs §8.5 recovery; failed/malformed load or paused/frozen recovery is `E_SDK_RECEIVE_STATE_FAILED`, an incompatible snapshot is `E_SDK_RECEIVE_STATE_INCOMPATIBLE`, and an out-of-set value is `E_SDK_UNKNOWN_CODE`; nothing is reset or deleted. In 0.5.0 Tor, managed containment is checked after the client-state check and again after untrusted recovery, before relay set/catch-up and before recording start success, returning `E_SDK_SESSION_FAILED` and preserving a readable archive. If containment is already present before relay-set/catch-up preparation, total factory/socket/REQ calls are zero; if detected later during the initial phase or before success, no new factory/socket/REQ call occurs after detection and existing resources follow bounded failed-start cleanup. Earlier active calls are not retrospectively counted as zero. This adds no such start code to 0.4.0 or 0.5.0 DIRECT. Every failed start in `CREATED` leaves no retained connection, subscription, timer or cached key after the profile's cleanup; a later start begins from scratch. |
| `send({ recipient, payload })` | `RUNNING` | `{ deliveryId, state: 'QUEUED' }` | Validates, seals `payload` through the session port, stores one outbound item through the storage port, and schedules delivery. Returns before any network attempt completes. |
| `getDelivery({ deliveryId })` | `RUNNING`, `STOPPED` | a delivery snapshot (§6.2) | Read-only. Unknown id returns `E_SDK_UNKNOWN_DELIVERY`. |
| `cancel({ deliveryId })` | `RUNNING` | `{ deliveryId, state: 'CANCELLED' }` | Moves a non-terminal item to `CANCELLED` and stops further attempts. A publication already handed to a relay is not recalled. A terminal item returns `E_SDK_DELIVERY_TERMINAL` and is unchanged. |
| `onEvent(listener)` | any | `{ unsubscribe }` | Registers a function listener for §7 events. Like every method here, `onEvent` resolves to a result envelope; on success its `value` is a frozen object with exactly one property, `unsubscribe`, a function that takes no argument, is synchronous and idempotent, returns `undefined` and never throws. Calling it removes the listener for future reservations; an already-reserved in-flight message retains its audience under §7. It is the only synchronous function the SDK hands back. |
| `shutdown()` | `CREATED`, `RUNNING` | `{ clientState: 'STOPPED', lost }` | Orderly stop, unconditional once called in an allowed state: stops scheduling, moves every non-terminal item to `LOST_ON_SHUTDOWN` and emits its event to the listeners registered before the call, delivering those events before it removes the listeners, closes subscriptions and relay connections, and clears every timer. `lost` is the number of items so reported. After it resolves, the client is `STOPPED`, and the SDK has called `clearTimer` for every timer handle it holds, closed every subscription and relay connection it opened, removed every listener registered before the call, and released its ports, transports and timers; it keeps an immutable terminal snapshot of each of its items so that `getDelivery` in `STOPPED` returns the item's final state (for example `LOST_ON_SHUTDOWN`); it makes no claim about an injected clock that ignores `clearTimer`. A storage port failure, a listener fault or an internal fault during shutdown never prevents these effects: lost reporting uses the SDK's own in-memory view of its items, and the method still resolves success. This is a departure from the no-change-on-failure rule, listed in §5.2. A second call returns `E_SDK_CLIENT_STOPPED`. |

| `publishKeyPackage()` | `RUNNING` | `{ keyPackageEventId, acceptedRelays }` | Create and sign a kind-4743 KeyPackage, publish on an independent relay set and remember its id for this client's lifetime. |
| `invite({ invitee })` | `RUNNING` | `{ keyPackageEventId, welcomeEventId, acceptedRelays }` | Fetch valid kind-4743 events of the named invitee, choose newest `created_at` and lowest id on a tie, call `startSession`, delegate wrap construction, and publish the wrap unchanged. |
| `acceptInvite({ inviter, keyPackageEventId })` | `RUNNING` | `{ inviter }` | Wait on an independent kind-1059 subscription addressed to the own key. Ignore failing candidates, require the explicitly named inviter, and pass the first acceptable Welcome to `joinSession`. |
| `acknowledgeMessage({ eventId })` | `RUNNING`; in `CREATED` only during a `start()` whose `load` succeeded | `{ eventId }` | Acknowledges one application result of the receive state (§8.5): removes its payload from the active durable state through `ack` and ends its redelivery. |

`acknowledgeMessage` rules: `eventId` is 64 lowercase hex digits in a closed argument object (else `E_SDK_INVALID_ARGUMENT`). Once `shutdown()` has been called it returns `E_SDK_CLIENT_STOPPED`; in `CREATED` before a successful `load` it returns `E_SDK_NOT_STARTED`; without `ports.receiveState` it returns `E_SDK_NOT_CONFIGURED` and calls no port. It succeeds for a `READY` id only after at least one reserved listener has been invoked with that entry in the current run (§7.1), through one `ack` write; and, idempotently without a write, for an id already acknowledged. A `READY` id not yet invoked in this run, an unknown id and a rejected id (present only in `seen`) return `E_SDK_UNKNOWN_MESSAGE`. While the receive state is paused or frozen, or when the `ack` write fails, it returns `E_SDK_RECEIVE_STATE_FAILED` (a failed `ack` freezes the receive state, §8.5). Concurrent calls for one id share one write. It is bounded by five port-call timeouts of host time; an internal fault or that bound is `E_SDK_INTERNAL`, and an out-of-set code from the receive state is `E_SDK_UNKNOWN_CODE` (§5.3). An acknowledgement in progress at `shutdown()` completes or fails within that bound.

With `ports.receiveState`, while the receive state is paused or frozen (§8.5), `send`, `publishKeyPackage`, `invite` and `acceptInvite` return `E_SDK_RECEIVE_STATE_FAILED` before any storage, provider or network mutation: `send` after the client-state check, both before and after reading its argument; the invitation methods after the client-state and `E_SDK_NOT_CONFIGURED` checks and before argument validation. Calls already in progress are checked by the caller's coordinator (§8.2).

A call in a client state not listed returns: `E_SDK_NOT_STARTED` in `CREATED`, `E_SDK_ALREADY_STARTED` for `start()` in `RUNNING`, and `E_SDK_CLIENT_STOPPED` in `STOPPED`. A `STOPPED` client never restarts; a new client is created instead, and it does not see the old client's items.

`send` argument rules:

- `recipient` is the recipient identity's public key as a lowercase 64-character hexadecimal string (the form the identity port of §8.3 returns). Anything else REJECTs with `E_SDK_INVALID_ARGUMENT`.
- `payload` is a `Uint8Array` of 1 byte up to the maximum `C-DLV` fixes. An empty or non-`Uint8Array` payload REJECTs with `E_SDK_INVALID_ARGUMENT`; an oversize one with `E_SDK_PAYLOAD_TOO_LARGE`. The SDK copies the bytes before it resolves; later mutation by the caller has no effect.
- `deliveryId` is assigned by the SDK, is unique within the client, and is an opaque string. It carries no meaning outside the process and is never derived from the payload, the recipient or a caller-supplied value.

Invitation argument objects are closed. `invitee` and `inviter` are lowercase 64-hex keys different from the own key. `keyPackageEventId` is 64 lowercase hex digits and identifies a KeyPackage successfully published by this client during its lifetime; otherwise `E_SDK_INVALID_ARGUMENT`. `acceptedRelays` is a frozen ascending array of exactly the `config.relays` indices that answered `OK true` during publication; it attests no peer receipt.

Each invocation owns its relay set, subscription id, connection, fetch/wait and publication phases, and disposes it before resolving; it never changes the delivery relay set. The fetch waits for every connected relay's `EOSE` or at most `perRelayTimeoutMs`. Publication ends at the first acceptance or the C-DLV §5.3 attempt timeout, at most `perRelayTimeoutMs`. `acceptInvite` admits a deadline of `deadlineMs`, checks it immediately before each `joinSession`, and a called `joinSession` decides its result. Clock waits have host `setTimeout` backstops of the same delay (deadline: `deadlineMs + 1000`); port calls use the host port-call timeout. The profile-specific host bounds, including factory connection timeout and total cleanup allowance, are owned once by `C-DLV` §3's lifecycle-bound table; the historical `+ 10000` invitation bounds apply only without a factory. In particular, `connectTimeoutMs < P` with a late acceptance must complete cleanup inside those bounds without converting a success into `E_SDK_INTERNAL`.

Invalid KeyPackages or wraps, other versions, a wrong seal signer or rumor pubkey, and an `unwrapGift` that throws, rejects, times out or returns malformed/out-of-set data are ignored without any event; waiting continues. A failing `startSession` or `joinSession` is `E_SDK_SESSION_FAILED`; malformed wrap construction is `E_SDK_IDENTITY_FAILED` and nothing is published. There is no rollback of caller state: failed join may consume a KeyPackage while the inviter retains its session; retry needs fresh engines, ports and clients on both sides.

At the synchronous `shutdown()` call every invocation is marked stopped and its relay set frozen. Every wait ends at its next frame or timer callback; no new port call begins, and an in-progress result is discarded when it settles. A late successful join can leave an unreported caller session. Shutdown step (2) does not wait for invitations. After all `LOST_ON_SHUTDOWN` events, step (4) disposes invitation sets concurrently with delivery disposal, each method resolves `E_SDK_CLIENT_STOPPED`, then shutdown resolves. Freezing does not shorten an invitation connection phase; the prior shutdown bound grows by at most one `perRelayTimeoutMs` plus one port-call timeout.

### 4.3 Inbound messages

Inbound application messages are delivered only through `MESSAGE_RECEIVED` events (§7). The SDK passes the inbound ciphertext to the session port's `open` method and emits the event only when `open` returns success. An inbound structure that fails parsing, version checks, signature verification or `open` emits no `MESSAGE_RECEIVED`; it emits `INBOUND_DISCARDED` with one of the three inbound discard codes of §5.2 and no payload, sender, or content-derived field. Duplicate inbound messages may be emitted more than once unless `C-DLV` suppresses them within the process lifetime; the interface makes no exactly-once claim.

With `ports.receiveState`, kind-4741 messages follow §8.5 instead: the session port's `open` is not called for them; an admitted event is staged durably, opened with `openCandidate` and committed, and only a committed application result is emitted as `MESSAGE_RECEIVED` (§7.1), redelivered until `acknowledgeMessage`. A committed rejection emits `INBOUND_DISCARDED` with `E_SDK_SESSION_FAILED` once and is never emitted as a message. Delivery stays at least once; the application de-duplicates by `eventId`.

### 4.4 Transport profile and public socket-factory port

`config.transport` (§4.1) selects the transport profile and is the only configuration through which
a caller may replace the transport that reaches a relay. Its closed object is
`{ profile, socketFactory?, connectTimeoutMs? }`.

- **`profile`** is mandatory when `transport` is present and is exactly `DIRECT` or
  `TOR_SOCKS5_ONION`. Any other value REJECTs with `E_SDK_INVALID_CONFIG` before the factory is read.
  `transport` absent means the historical direct profile with the host `WebSocket` and no factory,
  and no rule of this section applies to it.
- **`socketFactory`**, when present, is a closed object exposing a function `createSocket(url, context)`.
  It is mandatory in the Tor profile and optional in the direct profile. A missing, non-function or
  otherwise unusable `createSocket` REJECTs with `E_SDK_INVALID_CONFIG`.
- **`connectTimeoutMs`** is a positive safe integer in the range `C-DLV` §3 fixes for the selected
  profile. DIRECT takes that section's default only when it is absent; Tor requires it explicitly.
  A supplied DIRECT value controls the real pool's connection timer with or without a factory;
  the historical no-factory formulas retain their conservative 10000 ms upper allowance.

**No default in the Tor profile.** With `profile: 'TOR_SOCKS5_ONION'` the four timing fields
`connectTimeoutMs`, `perRelayTimeoutMs`, `maxAttempts` and `deadlineMs` are mandatory and explicit,
in the Tor ranges and under the three cross-field constraints of `C-DLV` §3. An omitted,
out-of-range or non-integer field REJECTs with `E_SDK_INVALID_CONFIG`, and no built-in value is
substituted at any level, including inside the adapter. The same profile requires `publicRelayHosts`
to be **absent**: a present key, even with an empty or `undefined` value, REJECTs with
`E_SDK_PROFILE_VIOLATION`, because key presence is checked and not emptiness.

**The socket-factory contract.** `createSocket(url, context)` is called synchronously and MUST return
synchronously. In Tor, its first argument is §4.6's canonical scheme/host/port serialisation,
including an explicit default port. In DIRECT, it is the accepted configured URL string unchanged,
including any permitted path or query, with no added port or normalisation. In either profile the
first argument and `context.relayUrl` are byte-identical.

- **Return.** An object with at least `send(data)`, `close()`, a readable `readyState` property and
  four assignable slots `onopen`, `onmessage`, `onclose` and `onerror`. The numeric `readyState`
  values are `CONNECTING = 0`, `OPEN = 1`, `CLOSING = 2` and `CLOSED = 3`.
- **Refusal.** A throw, a promise or thenable, a non-object, `null`, or an object missing any of
  those members is a port refusal of that call, not a delayed failure: the internal outcome is
  `TRANSPORT_EXHAUSTED` immediately (`C-DLV` §4.7 and §5.3), and no network attempt starts
  against the refused socket. A public `E_SDK_TRANSPORT_UNAVAILABLE` follows only the all-endpoint
  aggregation or guarded delivery-settlement conditions of §5.5.
- **No event before return.** The factory MUST NOT invoke any of the four slots before it returns;
  the SDK installs its callbacks after the call. This is a conformance obligation on the factory: the
  SDK does not observe an invocation that happened before it installed its callbacks, so it neither
  ignores nor penalises one. A factory that emits early does not conform, and the bench proves the
  ordering separately.
- **`context`** is frozen and has exactly the members
  `{ isolationKey, relayUrl, purpose, connectTimeoutMs, signal }`. `purpose` is `DELIVERY` or
  `INVITE`; `relayUrl` is the profile's endpoint identity above; `isolationKey` follows §4.5;
  `signal` is an `AbortSignal` from a per-socket global `AbortController`, additional to the SDK's
  own cancellation latch. No cancellation module or Node import is added to the core. A factory
  client requires these globals; their absence fails client creation as `E_SDK_INVALID_CONFIG`.
- **Release confirmation.** `onclose` is the confirmation that the socket's resources have been
  released. An `onclose` emitted by a wrapper before its resources are released does not count as
  that confirmation.
- **Ownership while connecting.** The SDK owns the socket from the moment the factory returns it,
  including while it is still connecting, so it cancels and closes a socket that never opened: the factory
  contract requires `close()` to be honoured in every `readyState`, and a factory that cannot honour it
  while `CONNECTING` is nonconforming.
- **Cleanup limit and reserve.** The SDK calls `close()` on every socket it abandons, including a
  socket that never opened, after latching SDK cancellation and aborting its signal, and waits for
  the release confirmation for at most `L` of host time, where
  `L` and the cleanup reserve `R_clean` are fixed by `C-DLV` §3 with `L < P = floor(perRelayTimeoutMs / 2)`
  and `L + R_clean ≤ P`. The total cleanup interval of one abandoned socket is therefore `L + R_clean`,
  which never exceeds `P`. When `L` expires the SDK force-closes through `close()` and keeps the whole
  reserve `R_clean` to observe the confirmation and release its own state. A missing confirmation by the
  end of that reserve is the port's defect: it is recorded in the delivery diagnostics of the attempt
  (never in a public event, a persisted record or a result code), it never extends the enclosing bound,
  and the SDK disposes its own state regardless. The core cannot destroy resources a nonconforming
  port hides.

The port is the only networking the SDK performs on the covered path. The core imports no SOCKS, TLS
or other networking library, reads no environment proxy variable, and follows no redirect, discovery,
NIP-05, WebRTC, STUN or push fallback when the factory is absent, refuses or fails (§4.1, §9, §10).
Two seams are named and must not be confused. The new seam is `socketTransport`: it creates **sockets**
and it is the public factory above. The pre-existing seam `transport.create` creates **relay pools** and
remains reachable only for in-process fakes, never from public wiring. The fake pool override and
`socketTransport` are mutually exclusive: supplying both is invalid configuration. Public factory
wiring constructs real `RelayPool` instances with the socket seam, profile and timeout; constructing
that pool is not invoking `transport.create`. A public client without a factory uses the real pool's
DIRECT constructor path, and never invokes the fake override (`C-DLV` §4.7).

### 4.5 Tor-instance prerequisites and isolation credential

The SDK neither reads a Tor configuration file nor a control port, and it cannot attest any of the
four prerequisites of a conforming Tor instance: a SOCKS port restricted to onion traffic
(`OnionTrafficOnly`); no address mapping applicable to the configured onions, including wildcards; a
control port either disabled or authenticated, with declared operators and mapping permissions and no
open unauthenticated controller; and a client-only instance with no hidden-service directory,
onion-routing or directory port. A violation of any of them can substitute a destination after a
formally correct `CONNECT`. The SDK declares these prerequisites, refuses to infer them and makes no
promise about them; the bench proves them separately, and a proxy configured to map a configured
onion to clearnet or to another onion MUST fail that proof.

The requested isolation is a per-endpoint proxy credential, not a promise of physically distinct
circuits:

```text
isolationKey = base64url(HMAC-SHA-256(K, "styx-tor-isolation/v1" || 0x00 || identityTag || 0x00 || canonicalRelayUrl || 0x00 || purpose))
```

`K` is 32 bytes generated once per client instance by the SDK's own secure random source, the one
§9 permits as `randomBytes` from the platform CSPRNG. It is never the
injectable backoff random of the delivery layer, which is caller-supplied and reproducible and therefore
unsuitable for a credential, and it is not `deliveryId`, which is a decimal counter. The generation
point is Tor client creation after configuration validation and before any relay is used; an entropy
failure there returns `E_SDK_INVALID_CONFIG`, the general creation-fault code, and creates no client.
`K` is never persisted, never written to a log and never
exposed.
`identityTag` is the 64 ASCII bytes of the lowercase hexadecimal public key of the identity port;
`canonicalRelayUrl` is the endpoint identity serialisation of §4.6; `purpose` is the ASCII value
`DELIVERY` or `INVITE`; the encoding is RFC 4648 base64url without padding. The credential is
therefore stable across reconnections of one instance and different for every identity, endpoint,
purpose and instance, and cannot be recomputed from public data alone; it does not protect against
correlation performed by other means. In `TOR_SOCKS5_ONION`, each upstream socket/stream, pool and adapter-owned connection
is bound to the identity and the effective credential that created it. The adapter MUST NOT reuse,
multiplex or share that upstream between distinct SDK identities, even for the same endpoint, or
replace its credential in place. A different identity requires a separately created upstream with
its own bound credential; reconnection preserves the same binding, and retirement/replacement
follows §4.4's bounded cleanup without reusing or rebinding the old upstream. This is an
application-resource rule, not a promise about Tor's
physical circuit choices. In the direct profile `context.isolationKey` is the configured relay string itself, unchanged, and no
credential is derived: the field exists because the frozen context of §4.4 has exactly five members in
both profiles, and a direct-profile factory receives the configured string there.

The reference adapter's inputs are normative. `proxyHost` is the numeric literal `127.0.0.1` or
`::1` and nothing else: a host name, an IP literal outside those two, or any non-loopback address
is rejected by `createTorSocketFactory` with the typed synchronous error of §9.2, before any lookup
or socket. `proxyPort` is an explicit safe integer in 1–65535 with no default. The configured onion name is passed to the proxy as a SOCKS5h
`CONNECT` with `ATYP=domain`, so the name is never resolved locally, not even from a cache, and a
request that would require a prior resolution is refused instead.

**SOCKS authentication.** The adapter offers exactly one SOCKS5 method: RFC 1929 username/password
authentication (`0x02`). Its greeting is exactly `05 01 02`; only a `05 02` selection is accepted.
No-authentication (`0x00`), another method, `0xff`, a malformed response or a nonzero RFC 1929
authentication status refuses the connection as `PROXY_REFUSED`, with no retry using another
method. The RFC 1929 request is `01 09 3c 74 6f 72 53 30 58 3e 30 2b <password>`:
the username is exactly the nine ASCII bytes `<torS0X>0` (Tor extension format type `0`, without
an RPC object ID); the password is exactly the 43 ASCII bytes of `context.isolationKey`, with no
padding, NUL, prefix, Unicode conversion or truncation. Only response `01 00` permits the SOCKS
CONNECT. This chooses the explicit stream-isolation-parameter form, not legacy isolation, of the
[Tor SOCKS extensions](https://spec.torproject.org/socks-extensions.html#interpreting-usernames-and-passwords)
and [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929); the verified instance must accept this form
and enforce SOCKS-authentication isolation on its effective port. An instance that refuses it does
not pass adapter qualification. Acceptance of distinct credentials alone proves no isolation;
the effective port policy must be checked, including during reconnections. No distinct physical
circuits are promised.

The caller-supplied factory sees the credential in `context`, and the local SOCKS proxy sees its
username and password. It MUST NOT be copied into a relay WebSocket URL, header, subprotocol,
frame, SDK/bench log, diagnostic or error. A Tor controller's own event stream can contain it: the
SDK declares that limit and promises nothing about what an external controller records, and the
bench redacts them in its controller logs.

### 4.6 Onion relay identity

In the Tor profile a configured relay is a remote onion v3 endpoint only: scheme `ws` or `wss`, host
exactly 56 characters from the RFC 4648 base32 alphabet `[a-z2-7]` followed by `.onion`. Those 56
characters decode to exactly 35 bytes in the order `PUBKEY || CHECKSUM || VERSION`: `PUBKEY` is the first
32 bytes, `CHECKSUM` the next two and `VERSION` the last byte. The host is admitted only when `VERSION`
is `0x03`, `CHECKSUM` equals the first two bytes of `SHA3-256(".onion checksum" || PUBKEY || 0x03)`, and
the 56 characters are the canonical lowercase encoding of those 35 bytes, so re-encoding them reproduces the
host byte for byte. No
normalisation of any kind is applied: no case folding, no padding, no percent-decoding and no
re-encoding, so a host that is not already lowercase REJECTs. The scheme is lowercase; there is no
trailing slash, path, query, fragment or userinfo; an explicit port is admitted only in the range
1–65535 without leading zeros, and an absent port is the scheme default. A clearnet host, an IP
literal, a loopback address, and a short, long or malformed onion all REJECT, and `publicRelayHosts`
MUST be absent (§4.4).

A `wss` endpoint keeps full certificate and hostname verification, and a failure of that verification
is the typed `TLS_FAILED` cause of `C-DLV` §5.3, a transport failure. The adapter never downgrades: it does
not retry a failed `wss` connection as `ws`, and it does not continue in cleartext or on another route
after a `TLS_FAILED`.

The endpoint identity is one value: the ASCII triple of scheme, host and explicit port, with the
default port written explicitly, serialised as a URL without a trailing slash. That same
serialisation is what the factory receives as `context.relayUrl`, what the isolation credential of
§4.5 hashes, and what a receive cursor names; an explicit `:80` therefore creates no second relay and
loses no cursor. Two configured relays whose endpoint identities are equal REJECT as duplicates.

The direct profile keeps its historical rules, including loopback `ws` with path and query and
normalised allowlisted `wss` hosts, with one exception in both versions: a remote onion endpoint is
REJECTed before any socket, DNS resolution or relay attempt. The rejection is explicit and takes
precedence over the allowlist rule of §4.1: a host whose ASCII-lowercased form ends in `.onion`, whatever its
length, is a remote onion endpoint, so an allowlist entry that would otherwise admit it admits nothing.
The per-version matrix is: 0.4.0 emits `E_SDK_INVALID_CONFIG`; 0.5.0 in the direct profile emits
`E_SDK_PROFILE_VIOLATION`; 0.5.0 in the Tor profile admits the endpoint, subject to this section. The direct profile's endpoint identity remains the configured
string, with no new canonicalisation.


## 5. Result envelope and codes

### 5.1 Envelope

`createStyxClient` and every client method of §4.2 return exactly one of these frozen, closed objects (`isKnownResultCode` is the single exception, §4):

- success: `{ ok: true, value }`;
- failure: `{ ok: false, code }`, where `code` is a member of `SdkResultCode`.

Nothing else is returned. A failure carries no message text, stack, upstream error, secret, plaintext, key, relay URL, path or host detail.

### 5.2 Closed code set

| Code | Meaning |
| --- | --- |
| `E_SDK_UNSUPPORTED_VERSION` | `config.interfaceVersion` is not a member of the closed version set of §3. |
| `E_SDK_INVALID_CONFIG` | Malformed configuration or an internal creation fault under §4.1, subject to its version/profile precedence. |
| `E_SDK_INVALID_ARGUMENT` | A method argument is missing, of the wrong type, malformed, or has an unknown field. |
| `E_SDK_PAYLOAD_TOO_LARGE` | `payload` exceeds the `C-DLV` maximum. |
| `E_SDK_NOT_STARTED` | The method needs `RUNNING` and the client is `CREATED`. |
| `E_SDK_ALREADY_STARTED` | `start()` on a `RUNNING` client. |
| `E_SDK_CLIENT_STOPPED` | Any state-changing call, or a second `shutdown()`, on a `STOPPED` client. |
| `E_SDK_STORAGE_NOT_EMPTY` | `start()` found an item already present in the storage port. |
| `E_SDK_NO_RELAY_AVAILABLE` | Zero initial connections without the all-transport condition of §5.5; also the historical zero-connection result without a factory. |
| `E_SDK_QUEUE_FULL` | `send` would exceed the in-memory queue bound `C-DLV` fixes. |
| `E_SDK_UNKNOWN_DELIVERY` | No item with that `deliveryId` exists in this client. |
| `E_SDK_DELIVERY_TERMINAL` | `cancel` on an item already in a terminal state. |
| `E_SDK_STORAGE_FAILED` | A storage port call failed, threw, timed out or returned a malformed value. |
| `E_SDK_SESSION_FAILED` | A session port call failed, threw, timed out or returned a malformed value. |
| `E_SDK_IDENTITY_FAILED` | An identity port call failed, threw, timed out or returned a malformed value. |
| `E_SDK_INBOUND_INVALID` | (`INBOUND_DISCARDED` only) An inbound structure failed parsing, version or signature checks. |
| `E_SDK_INTERNAL` | An internal fault with no more specific code. |
| `E_SDK_UNKNOWN_CODE` | A component or port produced a code or state outside the closed sets of this document. |

| `E_SDK_NOT_CONFIGURED` | Invitation port group is absent. |

| `E_SDK_PUBLISH_NOT_ACCEPTED` | No relay acknowledged the invitation publication. |

| `E_SDK_KEYPACKAGE_NOT_FOUND` | Fetch found no valid KeyPackage of the invitee. |

| `E_SDK_INVITE_TIMEOUT` | No acceptable Welcome before the wait deadline. |

| `E_SDK_RECEIVE_STATE_FAILED` | The receive-state port failed, threw, timed out or returned a malformed value, or the receive state is paused or frozen (§8.5). |
| `E_SDK_RECEIVE_STATE_INCOMPATIBLE` | `load` reported, or returned, a snapshot of another identity, scope or schema, or one the caller found inconsistent (§8.5). |
| `E_SDK_RECEIVE_STATE_CONFLICT` | (receive-state port and `RECEIVE_STATE_FAILED` only) A write named a revision other than the current one. |
| `E_SDK_RECEIVE_STATE_CAPACITY` | (receive-state port only) A `commit` was refused for capacity and wrote nothing. |
| `E_SDK_UNKNOWN_MESSAGE` | `acknowledgeMessage` named no acknowledgeable application result (§4.2). |
| `E_SDK_PROFILE_VIOLATION` | (`createStyxClient` only) A syntactically valid relay or a configuration value is forbidden by the selected transport profile (§4.4, §4.6). |
| `E_SDK_TRANSPORT_UNAVAILABLE` | (0.5.0 factory clients only) All-transport initial aggregation in `start`/invitation results, or the guarded delivery-attempt settlement in `lastCode`; one endpoint's refusal alone does not determine a public result (§5.5; `C-DLV` §4.7). |

`E_SDK_INBOUND_INVALID`, `E_SDK_SESSION_FAILED` and `E_SDK_UNKNOWN_CODE` are the only codes that appear in `INBOUND_DISCARDED`: the first for parsing, version and signature failures, the second for a failed `open`, the third when a lane component or the session port yields a value outside the closed sets (§5.3). `E_SDK_INBOUND_INVALID` never appears in a method result.

When a method other than `shutdown()` fails, it makes no change visible to the caller as a usable item: an item is either fully created (stored, with its `deliveryId` returned) or not created as a deliverable item. If a storage write may have happened before a later step failed, the SDK removes the item before resolving; if that removal itself fails, the method resolves `E_SDK_STORAGE_FAILED`, and the residual item, if present, is never sent and is reported through events as `FAILED_NOT_ACCEPTED`. For delivery items these are the only two departures from no-change-on-failure: this residual-item rule and the unconditional `shutdown()` of §4.2. Invitation methods create no delivery item and cannot roll back caller session state or a published event (§4.2). The four invitation codes occur only in invitation method results, never in `INBOUND_DISCARDED`. The five codes added by M3-RECEIVE-1 (`E_SDK_RECEIVE_STATE_FAILED`, `E_SDK_RECEIVE_STATE_INCOMPATIBLE`, `E_SDK_RECEIVE_STATE_CONFLICT`, `E_SDK_RECEIVE_STATE_CAPACITY`, `E_SDK_UNKNOWN_MESSAGE`) and the two added by interface 0.5.0 (`E_SDK_PROFILE_VIOLATION`, `E_SDK_TRANSPORT_UNAVAILABLE`) never appear in `INBOUND_DISCARDED`; `E_SDK_RECEIVE_STATE_CONFLICT` and `E_SDK_RECEIVE_STATE_CAPACITY` are never returned by a method.

### 5.3 Unknown codes and states fail closed

- **Inside the SDK.** A code, state or outcome produced by a lane component or a port that is not a member of the closed sets here is never forwarded as is. In a result of a client method of §4.2 it becomes `{ ok: false, code: 'E_SDK_UNKNOWN_CODE' }`; `createStyxClient` calls no port or lane component, and any internal fault there returns `E_SDK_INVALID_CONFIG`, never success. For a non-terminal outbound item it moves the item to `FAILED_NOT_ACCEPTED` (if no relay acceptance was recorded) or, in `RECIPIENT_RECEIPT` mode after a relay acceptance was recorded, to `FAILED_NO_RECEIPT`, with `lastCode: 'E_SDK_UNKNOWN_CODE'`, and stops further attempts. A terminal item, including `RELAY_ACCEPTED` in `RELAY_ACCEPTANCE_ONLY` mode (where relay acceptance is itself terminal), is never changed by an unknown value. It never yields `ok: true`, a success state or a success event; the only success that can coexist with an unknown value is the unconditional `shutdown()` result, which reports the affected item as `LOST_ON_SHUTDOWN`, never as delivered.
- **In consumers.** A consumer MUST treat as failure any envelope whose `ok` is not exactly the boolean `true`, any `code` for which `isKnownResultCode` is `false`, any delivery state not in §6 and any event kind not in §7. A consumer MUST NOT infer success, acceptance or receipt from an unknown value.
- Unknown is never mapped to a weaker failure, retried as success, or ignored.
- **Versioned lookup, by slot and operation.** Define the historical 0.3.1 result-code set as the
  0.4.0 `resultCodesByVersion` set minus exactly `E_SDK_RECEIVE_STATE_FAILED`,
  `E_SDK_RECEIVE_STATE_INCOMPATIBLE`, `E_SDK_RECEIVE_STATE_CONFLICT`,
  `E_SDK_RECEIVE_STATE_CAPACITY` and `E_SDK_UNKNOWN_MESSAGE`. This is the unchanged 22-code
  local set, not the public one-argument predicate. The following table is authoritative:

  | Client version / operation and slot | Accepted code set |
  |---|---|
  | 0.4.0 outbox and legacy inbound closed `code` slots | Historical 0.3.1 set only |
  | 0.4.0 `storage.list()` record `lastCode`, before shape/emptiness checks | `null` or historical 0.3.1 set only |
  | Other 0.4.0 code lookup (client, invitation, durable receive/acknowledge) | 0.4.0 27-code set |
  | 0.5.0 closed `code` slots, including client, invitation, outbox, receipts and acknowledge | Client's 0.5.0 29-code set |
  | 0.5.0 `storage.list()` record `lastCode`, before shape/emptiness checks | `null` or client's 0.5.0 29-code set |
  | Port-return `lastCode` inspected by outbox or legacy inbound closed-slot validation, either version, before return-shape checks | Only that version's narrower `C-DLV.lastCodesByVersion` set, including `null`; not the `storage.list()` record lookup set |
  | Client-wrapper closed-slot and `readSnapshot` validation of a component-returned `lastCode` | 0.4.0: `null` or its 27-code set; 0.5.0: `null` or the selected 29-code set; this read acceptance does not enlarge lane emission sets |
  | Operational delivery decision/snapshot `lastCode` emitted by the lane, either version | Only that version's narrower `C-DLV.lastCodesByVersion` set, including `null` |

  A known lookup value is still subject to the narrower method/operation set; do not widen an
  emitted result or decision merely because a value is readable from storage. In particular a
  0.4.0 store record carrying `E_SDK_UNKNOWN_MESSAGE` returns `E_SDK_UNKNOWN_CODE` before the
  nonempty-store rule, not `E_SDK_STORAGE_NOT_EMPTY`. No 0.5.0 lookup uses the predicate's
  one-argument default. A `lastCode` on a port response is checked whenever the outbox or legacy
  inbound path inspects that closed slot, even if the return is otherwise malformed. A value
  outside the restricted per-version set yields `E_SDK_UNKNOWN_CODE` before shape-error
  classification; for example 0.4.0 `storage.put()` returning an object with
  `lastCode: 'E_SDK_QUEUE_FULL'`, with successful cleanup, makes `send()` return
  `E_SDK_UNKNOWN_CODE`, not `E_SDK_STORAGE_FAILED`. This changes no historical method result or event field.

### 5.4 Method → code table

A method never returns a code outside its row (§12). `E_SDK_RECEIVE_STATE_FAILED`, `E_SDK_RECEIVE_STATE_INCOMPATIBLE` and `E_SDK_UNKNOWN_MESSAGE` are returned only with `ports.receiveState`; without it, `acknowledgeMessage` returns `E_SDK_NOT_CONFIGURED` once started. The two codes marked `0.5.0 only` are admitted by a client created with `styx-m3-sdk/0.5.0-experimental` and by no other version: a client created with `styx-m3-sdk/0.4.0-experimental` never returns them, and a value of either code reaching it from a component or port reads as `E_SDK_UNKNOWN_CODE` (§5.3). `E_SDK_PROFILE_VIOLATION` is a configuration-surface code and never appears in `lastCode`; `E_SDK_TRANSPORT_UNAVAILABLE` appears in `lastCode` and in the permitted method rows below and nowhere else. `send` still returns `QUEUED` before network work: its later transport failure is a delivery snapshot/event `lastCode`, never a synchronous transport refusal from `send`. The `E_SDK_SESSION_FAILED` start condition is added only for 0.5.0 Tor containment (§4.2); the 0.4.0 start row and 0.5.0 DIRECT exclude that condition.

| Method | Codes |
| --- | --- |
| `createStyxClient` | `E_SDK_UNSUPPORTED_VERSION`, `E_SDK_INVALID_CONFIG`, `E_SDK_PROFILE_VIOLATION` (0.5.0 only) |
| `start` | `E_SDK_SESSION_FAILED` (0.5.0 Tor only), `E_SDK_ALREADY_STARTED`, `E_SDK_CLIENT_STOPPED`, `E_SDK_STORAGE_NOT_EMPTY`, `E_SDK_NO_RELAY_AVAILABLE`, `E_SDK_STORAGE_FAILED`, `E_SDK_IDENTITY_FAILED`, `E_SDK_INTERNAL`, `E_SDK_UNKNOWN_CODE`, `E_SDK_RECEIVE_STATE_FAILED`, `E_SDK_RECEIVE_STATE_INCOMPATIBLE`, `E_SDK_TRANSPORT_UNAVAILABLE` (0.5.0 only) |
| `send` | `E_SDK_NOT_STARTED`, `E_SDK_CLIENT_STOPPED`, `E_SDK_INVALID_ARGUMENT`, `E_SDK_PAYLOAD_TOO_LARGE`, `E_SDK_QUEUE_FULL`, `E_SDK_STORAGE_FAILED`, `E_SDK_SESSION_FAILED`, `E_SDK_INTERNAL`, `E_SDK_UNKNOWN_CODE`, `E_SDK_RECEIVE_STATE_FAILED` |
| `getDelivery` | `E_SDK_NOT_STARTED`, `E_SDK_INVALID_ARGUMENT`, `E_SDK_UNKNOWN_DELIVERY`, `E_SDK_STORAGE_FAILED`, `E_SDK_INTERNAL`, `E_SDK_UNKNOWN_CODE` |
| `cancel` | `E_SDK_NOT_STARTED`, `E_SDK_CLIENT_STOPPED`, `E_SDK_INVALID_ARGUMENT`, `E_SDK_UNKNOWN_DELIVERY`, `E_SDK_DELIVERY_TERMINAL`, `E_SDK_STORAGE_FAILED`, `E_SDK_INTERNAL`, `E_SDK_UNKNOWN_CODE` |
| `onEvent` | `E_SDK_INVALID_ARGUMENT`, `E_SDK_INTERNAL`, `E_SDK_UNKNOWN_CODE` |
| `shutdown` | `E_SDK_CLIENT_STOPPED` |
| `publishKeyPackage` | `E_SDK_NOT_STARTED`, `E_SDK_CLIENT_STOPPED`, `E_SDK_NOT_CONFIGURED`, `E_SDK_NO_RELAY_AVAILABLE`, `E_SDK_INTERNAL`, `E_SDK_UNKNOWN_CODE`, `E_SDK_SESSION_FAILED`, `E_SDK_IDENTITY_FAILED`, `E_SDK_PUBLISH_NOT_ACCEPTED`, `E_SDK_RECEIVE_STATE_FAILED`, `E_SDK_TRANSPORT_UNAVAILABLE` (0.5.0 only) |
| `invite` | `E_SDK_NOT_STARTED`, `E_SDK_CLIENT_STOPPED`, `E_SDK_NOT_CONFIGURED`, `E_SDK_NO_RELAY_AVAILABLE`, `E_SDK_INTERNAL`, `E_SDK_UNKNOWN_CODE`, `E_SDK_INVALID_ARGUMENT`, `E_SDK_KEYPACKAGE_NOT_FOUND`, `E_SDK_SESSION_FAILED`, `E_SDK_IDENTITY_FAILED`, `E_SDK_PUBLISH_NOT_ACCEPTED`, `E_SDK_RECEIVE_STATE_FAILED`, `E_SDK_TRANSPORT_UNAVAILABLE` (0.5.0 only) |
| `acceptInvite` | `E_SDK_NOT_STARTED`, `E_SDK_CLIENT_STOPPED`, `E_SDK_NOT_CONFIGURED`, `E_SDK_NO_RELAY_AVAILABLE`, `E_SDK_INTERNAL`, `E_SDK_UNKNOWN_CODE`, `E_SDK_INVALID_ARGUMENT`, `E_SDK_SESSION_FAILED`, `E_SDK_INVITE_TIMEOUT`, `E_SDK_RECEIVE_STATE_FAILED`, `E_SDK_TRANSPORT_UNAVAILABLE` (0.5.0 only) |
| `acknowledgeMessage` | `E_SDK_NOT_STARTED`, `E_SDK_CLIENT_STOPPED`, `E_SDK_NOT_CONFIGURED`, `E_SDK_INVALID_ARGUMENT`, `E_SDK_UNKNOWN_MESSAGE`, `E_SDK_RECEIVE_STATE_FAILED`, `E_SDK_INTERNAL`, `E_SDK_UNKNOWN_CODE` |

### 5.5 Transport condition, code and surface

This is the single condition-to-code table for the profile increment. `C-DLV` §4.7 and §5.3
implement it without adding a public result shape or code. Configuration precedence is §4.1;
method state/not-configured checks retain their precedence over runtime work.

| Condition | Code or result | Surface and scope |
| --- | --- | --- |
| Malformed transport/factory shape, missing/invalid Tor timing, malformed onion or creation fault, including entropy failure | `E_SDK_INVALID_CONFIG` | `createStyxClient`; zero network attempts |
| Valid destination forbidden by the profile, or any present Tor `publicRelayHosts` key | `E_SDK_PROFILE_VIOLATION` in 0.5.0; DIRECT onion refusal remains `E_SDK_INVALID_CONFIG` in 0.4.0 | configuration only; never `lastCode` |
| Already-contained managed Tor state after client-state checks | `E_SDK_SESSION_FAILED` | 0.5.0 Tor `start`, before relay set/catch-up; not a new DIRECT or 0.4.0 start result |
| Factory structural refusal (throw, thenable, non-object or missing socket member) | endpoint `TRANSPORT_EXHAUSTED` immediately | internal callback; public result depends on aggregation or settlement below |
| Initial phase ends with at least one connected endpoint | success envelope `{ ok: true, value: { clientState: 'RUNNING', connectedRelays } }` | public `start`; internal relay-set `start` returns exactly `{ connectedRelays }` |
| Initial phase has zero connected and every endpoint failed for transport, including structural refusals | `E_SDK_TRANSPORT_UNAVAILABLE` | 0.5.0 factory `start` or invitation method result; initial aggregation does not require three operational failures |
| Initial phase has zero connected and at least one relay-class, unknown or still-connecting endpoint | `E_SDK_NO_RELAY_AVAILABLE` | 0.5.0 factory `start`/invitation; without a factory, every zero-connection phase keeps this historical result |
| Third ordinary operational transport failure for one endpoint | endpoint `TRANSPORT_EXHAUSTED` | internal callback only; no delivery transition or method result at that instant |
| Current unaccepted `IN_FLIGHT` delivery at `onAttemptSettled`, all endpoints still exhausted after every clock recheck, valid clock before deadline and no containment | `FAILED_NOT_ACCEPTED` with `lastCode: 'E_SDK_TRANSPORT_UNAVAILABLE'` | 0.5.0 factory delivery snapshot, delivery event and existing storage-record field; even with attempts/deadline remaining |
| At least one endpoint not exhausted at the current settlement check | historical retry-or-fail result | unchanged branch, including `lastCode: null` at exhausted attempts; no new clock/G3 access in that branch |
| New settlement branch observes containment, a changed attempt or a changed item state | no new transition/code | preserve the current state; historical deadline still applies |
| New settlement branch retains its preconditions, then clock faults or reaches deadline | `E_SDK_INTERNAL` fault, or historical deadline with `lastCode: null`, respectively | delivery only, under `C-DLV` §4.7 guards |
| Relay-only publication failure after a usable tunnel, or no publication acceptance | historical relay/delivery codes and outcomes | no transport-budget increment; invitation no-acceptance remains `E_SDK_PUBLISH_NOT_ACCEPTED` |

Initial endpoint results and operational counters are distinct. An attempt belongs to its starting
phase; an ordinary initial transport failure reported late never increments the operational counter.
Structural refusal exhausts immediately in either phase. The internal `transportOutcome` field and
callback are owned by `C-DLV` §5.3 and are neither a public event field nor an extra stored field.

## 6. Delivery states

### 6.1 Closed state enumeration

| State | Terminal | Meaning | Does NOT mean |
| --- | --- | --- | --- |
| `QUEUED` | no | Stored in the in-memory queue; no attempt in progress. | Any network activity. |
| `IN_FLIGHT` | no | A publication attempt to the configured relays is in progress. | That any relay received it. |
| `RELAY_ACCEPTED_AWAITING_RECEIPT` | no | At least one relay acknowledged the publication; `receiptMode` is `RECIPIENT_RECEIPT` and no valid recipient receipt has arrived yet. | Recipient receipt; storage by every relay. |
| `RELAY_ACCEPTED` | yes | At least one relay acknowledged the publication; `receiptMode` is `RELAY_ACCEPTANCE_ONLY`. Success state of that mode. | Recipient receipt or reading. |
| `RECIPIENT_RECEIPT_RECEIVED` | yes | A receipt for this item, attributed to the recipient identity and validated as `C-DLV` specifies, was received. Success state of `RECIPIENT_RECEIPT` mode. | That a person read the message. |
| `FAILED_NOT_ACCEPTED` | yes | Attempts or deadline exhausted, or an unrecoverable fault, before any relay acknowledgement. | That no relay or recipient got the bytes. |
| `FAILED_NO_RECEIPT` | yes | At least one relay acknowledged, but no valid recipient receipt arrived by the deadline (`RECIPIENT_RECEIPT` mode), or an unrecoverable fault after acknowledgement. | That the recipient did not receive the message. |
| `CANCELLED` | yes | Cancelled by the caller before reaching another terminal state. | That an already published copy was withdrawn. |
| `LOST_ON_SHUTDOWN` | yes | Non-terminal at an orderly `shutdown()`. | Anything about whether a copy reached a relay or recipient. |

Allowed transitions (`C-DLV` fixes when each is taken, never adds one). The "outbound queue states" that the scope record assigns to `C-DLV` are its internal queue states; each maps onto exactly one state of this closed public enumeration, and `C-DLV` times them but cannot extend or rename this enumeration:

- `QUEUED` → `IN_FLIGHT`, `CANCELLED`, `FAILED_NOT_ACCEPTED`, `LOST_ON_SHUTDOWN`;
- `IN_FLIGHT` → `QUEUED` (retry scheduled), `RELAY_ACCEPTED_AWAITING_RECEIPT`, `RELAY_ACCEPTED`, `FAILED_NOT_ACCEPTED`, `CANCELLED`, `LOST_ON_SHUTDOWN`;
- `RELAY_ACCEPTED_AWAITING_RECEIPT` → `RECIPIENT_RECEIPT_RECEIVED`, `FAILED_NO_RECEIPT`, `CANCELLED`, `LOST_ON_SHUTDOWN`;
- every terminal state → none.

In `RECIPIENT_RECEIPT` mode, `RELAY_ACCEPTED` is unreachable. In `RELAY_ACCEPTANCE_ONLY` mode, `RELAY_ACCEPTED_AWAITING_RECEIPT`, `RECIPIENT_RECEIPT_RECEIVED` and `FAILED_NO_RECEIPT` are unreachable. A once-recorded relay acknowledgement is never forgotten: an item that reached `RELAY_ACCEPTED_AWAITING_RECEIPT` never later reports `FAILED_NOT_ACCEPTED`. Every item reaches exactly one terminal state, and it does so no later than its deadline plus the bounded processing slack `C-DLV` fixes, unless the process ends first. The deadline is measured by the clock port (§8.4); the SDK also arms a host `setTimeout` backstop for it, as §8 does for port calls, so a clock whose timers never fire cannot keep an item non-terminal past that bound.

### 6.2 Delivery snapshot

`getDelivery` returns a frozen, closed object:

| Field | Type |
| --- | --- |
| `deliveryId` | string |
| `recipient` | lowercase 64-hex string, as passed to `send` |
| `state` | member of `DeliveryState` |
| `terminal` | boolean, exactly as in §6.1 |
| `attempts` | non-negative integer, never above `maxAttempts` |
| `createdAt` | number from `clock.now()` |
| `deadlineAt` | number from `clock.now()`; finite |
| `lastCode` | `null` or an operational code admitted for the client version by C-DLV §4.5; never `E_SDK_PROFILE_VIOLATION` |
| `relayOutcomes` | frozen array, one entry per configured relay in `config.relays` order: `{ relayIndex, outcome }` |

A snapshot contains no payload, ciphertext, secret key material or relay URL; the recipient's public key is its only key-related field. Relays are identified by their index in `config.relays`.

### 6.3 Per-relay outcome enumeration

`RelayOutcome` is closed: `PENDING`, `ACCEPTED`, `REJECTED`, `TIMED_OUT`, `UNREACHABLE`. `C-DLV` fixes when each is set and how it combines across attempts. A relay that hangs is reported as `TIMED_OUT` after its per-relay timeout and never delays the outcome of any other relay. `ACCEPTED` means only that this relay acknowledged the publication.

## 7. Events

`SdkEventKind` is closed. Every event is a frozen, closed object `{ kind, ...fields }`:

| Kind | Fields |
| --- | --- |
| `CLIENT_STATE_CHANGED` | `clientState` |
| `DELIVERY_STATE_CHANGED` | `deliveryId`, `state`, `terminal`, `lastCode` |
| `MESSAGE_RECEIVED` | `sender` (lowercase 64-hex public key the inbound structure was verified against), `payload` (a fresh `Uint8Array` returned by the session port's `open`, or with `ports.receiveState` a fresh copy of the committed plaintext), `eventId` (the 64 lowercase hex event id of the inbound kind-4741 event, with or without `ports.receiveState`) |
| `INBOUND_DISCARDED` | `code` (`E_SDK_INBOUND_INVALID`, `E_SDK_SESSION_FAILED` or `E_SDK_UNKNOWN_CODE`) |
| `RECEIVE_STATE_CAPACITY` | `scope` (the scope literal of §8.5) |
| `RECEIVE_STATE_FAILED` | `code` (`E_SDK_RECEIVE_STATE_FAILED`, `E_SDK_RECEIVE_STATE_CONFLICT` or `E_SDK_UNKNOWN_CODE`) |
| `RECEIVE_STATE_CLOCK_SKEW` | `scope` (the scope literal of §8.5), `relay` (the exact string of `config.relays` concerned) |

Rules:

- Listeners are called asynchronously, after the state change they report is recorded, in registration order. An exception thrown or a promise rejected by a listener is caught and ignored; it never changes delivery, state or other listeners.
- `DELIVERY_STATE_CHANGED` is emitted once per transition, and the terminal transition of an item is emitted exactly once while the client lives. Already emitted events are not replayed to later listeners.
- For `MESSAGE_RECEIVED`, before starting `session.open` the SDK reserves the currently live `onEvent` registrations. With none, the validated event waits as ciphertext under C-DLV's shared 1 024-entry volatile bound; no open, processed-id insertion or receipt occurs. A newly registered listener wakes this queue. All callbacks qualify, including callbacks ignoring that event kind. Admitted messages are opened in local arrival order; no sender/global ordering claim follows.
- Unsubscribing the last listener pauses future opens. A callback reserved for an already-started open remains eligible for that one delivery after unsubscribe or the start of shutdown; no later registration receives that message. Each reserved callback receives its own payload copy asynchronously in registration order. Its invocation, including a throw/rejected promise, authorizes a requested receipt; callback completion/processing/reading is not awaited or attested. Shutdown starts no new open, drops unopened ciphertext, and settles that already-reserved delivery within the existing host-time bounds before disposal. No replay or recovery survives restart.
- `MESSAGE_RECEIVED` carries no relay URL, transport identifier, timing or raw transport event. It may be emitted more than once for the same message (§2 bound 2 and §4.3).
- The three `RECEIVE_STATE_*` kinds occur only with `ports.receiveState` (§8.5) and are delivered like ordinary events. `RECEIVE_STATE_CAPACITY` is emitted once per crossing of a quota; `RECEIVE_STATE_FAILED` once per entry into the paused or frozen condition from the normal one; `RECEIVE_STATE_CLOCK_SKEW` at most once per relay per run. None of them is emitted after `shutdown()` has been called.

The third and fourth rules above (reservation before `session.open`; unsubscription, shutdown and no recovery after restart) describe the path without `ports.receiveState`. With it, kind-4741 messages are emitted under §7.1 instead; `INBOUND_DISCARDED` keeps its three codes.

### 7.1 Emission with `ports.receiveState`

- Only a committed application result (a `READY` entry, §8.5) is emitted, never before its durable `commit` or a `resolve` reporting `committed`, and no ciphertext waits for an audience: admission, staging, opening and committing proceed without a listener.
- A `READY` entry is dispatched when it can reserve the `onEvent` registrations live at that moment, as one reserved delivery with a fresh payload copy per callback in registration order. Without a live registration it stays `READY`; a new registration wakes emission of every unacknowledged `READY` entry. At most one dispatch per entry is scheduled or in flight; further wakeups for it are coalesced.
- `READY` entries are emitted in commit order (loaded entries first, in `load` order): after `load` in `start()` (before the first relay connection), at commit, at each new registration, and by a redelivery pass every 60 000 ms on the clock port while `RUNNING`. Redelivery continues during the run and after restart until `acknowledgeMessage` succeeds for the entry; listener invocation, return, throw or rejection is not acknowledgement.
- The entry is read once when its dispatch runs: an entry acknowledged since the dispatch was scheduled invokes no callback; otherwise it is marked invoked for the current run immediately before its reserved callbacks are called, so a callback may acknowledge it. The invocation, including a throw or rejected promise, makes a requested receipt due (§8.5).
- From the synchronous `shutdown()` call no new dispatch is scheduled; a dispatch already scheduled settles within the existing drain bound. Unacknowledged entries stay `READY` in the receive state.

## 8. Injected ports

All ports are caller-supplied objects. The SDK calls them only through the methods below, treats every return value as untrusted, and validates its shape. Every storage, session, identity and receive-state port method may be synchronous or return a promise. A port call that throws, rejects, returns a malformed value, or does not settle within the port-call timeout is a failure of that port (`E_SDK_STORAGE_FAILED`, `E_SDK_SESSION_FAILED`, `E_SDK_IDENTITY_FAILED` or, for the receive-state port of §8.5, `E_SDK_RECEIVE_STATE_FAILED`; a failure of `openCandidate` or `isKnownSender` follows §8.5). The port-call timeout is always finite: `C-DLV` fixes its value, which never exceeds the client's `delivery.perRelayTimeoutMs`, and the SDK enforces it with the host's own `setTimeout`, not with the injected clock port, so neither a port that never settles nor a clock whose timers never fire can hold a method open past that bound. Clock and random port methods (§8.4) are called synchronously; a promise or other non-synchronous return from them is an invalid value. The SDK never reads a port's other properties, never wraps or replaces a port, and never serialises a port object.

G3 (Issue #599, approval #400/7506478854) makes one exception to the last sentence, for the clock port only. `styx-js/src/sdk/client.js` gives the relay sets, both the delivery relay set and those of the invitation operations, an internal `relayClock` object instead of the clock object. Outside the synchronous arming of a publication attempt timeout its `now`, `setTimer` and `clearTimer` forward to the clock: each call reads the member on the clock, calls it with the clock as receiver and the arguments received, and passes on its return value or exception unchanged, so a later change of a member is observed. The attempt timeout of a publication is armed on the clock by `client.js` before the relay set is entered, with a containment check before the member is read, after it is read and after the call; the relay set then takes that handle from `relayClock` with no further call to the clock. A handle armed this way and not taken stays inert until it fires or `shutdown()` clears it. Every other component receives the clock object itself; no other port is wrapped or replaced.

No port may be backed, inside the lane, by `styx-js/src/storage/**`, `styx-js/src/crypto/**`, `styx-js/src/config/**`, `styx-js/apps/**` or the M2 session adapter. Lane code does not import those paths (§9). Wiring the SDK to the M2 adapter or to durable storage is a separate owner act; until then any such wiring is unsupported and carries no claim. Durable receive state behind the optional caller-injected port of §8.5 is the one authorized exception to the latter (M3-RECEIVE-1 scope extension #400/6629916795, shared source #556); the caller implements it, and no lane module backs it. The sole M3-INVITE exception is the unchanged `MlsEngine` and vendored WASM used by `styx-js/test/sdk-mls/invite-mls.test.js`, under #317/6316724633; no product module or other test inherits it.

### 8.1 Storage port (`ports.storage`)

The outbound queue lives in memory behind this port in the early lane. The lane's implementation (card `I-QUEUE`) is an in-memory store; there is no durable implementation.

| Method | Input | Success return |
| --- | --- | --- |
| `put(record)` | an SDK-internal outbound record | `true` |
| `get(deliveryId)` | string | the record, or `null` |
| `update(deliveryId, record)` | string, record | `true`; `false` if absent |
| `remove(deliveryId)` | string | `true`; `false` if absent |
| `list()` | — | array of records |

Records are opaque to the port and SDK-internal; their fields are fixed by `C-DLV` and are not a persisted format. The port stores and returns them without interpretation. Holding a record in the port is not a delivery guarantee. Even if a caller injects a store that outlives the process, the SDK makes no cross-restart claim: `start()` REJECTs a non-empty store with `E_SDK_STORAGE_NOT_EMPTY` and never resumes, replays or re-sends a stored item.

### 8.2 Session port (`ports.session`)

| Method | Input | Success return |
| --- | --- | --- |
| `seal({ recipient, plaintext })` | lowercase 64-hex string, `Uint8Array` | `{ ciphertext }`, a non-empty `Uint8Array` |
| `open({ sender, ciphertext })` | lowercase 64-hex string, `Uint8Array` | `{ plaintext }`, a `Uint8Array` |

The SDK seals every outbound payload once in `send` and stores only the sealed bytes; retransmissions reuse those bytes and never call `seal` again. The SDK never inspects ciphertext. A session port that returns its input unchanged is allowed in tests; then no payload confidentiality exists, and the SDK claims none in any case. The early lane provides no session-backed encryption through the M2 adapter.

Optional invitation session methods, present exactly when both optional identity methods are present:

| Method | Input | Success return |
| --- | --- | --- |
| `createKeyPackage()` | — | `Uint8Array`, 1–65 536 bytes |
| `startSession({ peer, keyPackage })` | lowercase peer key; KeyPackage bytes | closed `{ welcome, ratchetTree }`, each `Uint8Array`, 1–262 144 bytes |
| `joinSession({ peer, welcome, ratchetTree })` | lowercase peer key and bounded bytes | `true` |

The caller MUST bind the KeyPackage credential to `peer`, create exactly a two-member session in `startSession`, and fail without creation for a wrong credential or existing peer session. `joinSession` MUST fail for a different other member or an existing peer session, else bind the group to `peer`; it may consume local KeyPackage state even on failure. Subsequent `seal`/`open` for that peer use that group. These are caller semantics, not properties the SDK verifies. A size violation is the corresponding session-port failure.

Receive session methods, required exactly when `ports.receiveState` is present (§4.1, §8.5) and called only for kind-4741 events:

| Method | Input | Success return |
| --- | --- | --- |
| `openCandidate({ sender, ciphertext })` | lowercase 64-hex string, non-empty `Uint8Array` | closed `{ receiveOutcome, ticket, plaintext? }`: `receiveOutcome` is `application`, `retry` or `reject` (its own closed set, never a `RelayOutcome`); `plaintext`, a `Uint8Array`, is present exactly for `application`; `ticket` is present, opaque, and passed unchanged to `commit` |
| `isKnownSender({ sender })` | lowercase 64-hex string | boolean |

`reject` is only for a positively classified permanent rejection, at least: a ciphertext that is not an MLS application `PrivateMessage`, and an application message that yields no peer plaintext. Every other failure, including a binding error of an established session and every engine exception, is `retry`. `isKnownSender` is `true` only when the caller holds a durable peer binding for `sender`. A throw, rejection, timeout or malformed return of either method is neither `retry` nor `false` as a value: for `openCandidate` the entry stays `PENDING` as for `retry`; for `isKnownSender` the event is not staged and the relay's cursor barrier fails (§8.5). An out-of-set value also emits `INBOUND_DISCARDED` with `E_SDK_UNKNOWN_CODE`.

Caller semantics with `ports.receiveState` (normative, not checked by the SDK): one exclusive coordinator per MLS provider, shared by every port that uses it, serialises `openCandidate`, `commit`, `resolve` and candidate installation with every other provider mutation (`seal`, `createKeyPackage`, `startSession`, `joinSession`), and checks calls already in progress immediately before each provider mutation while the receive state is frozen (§8.5); no operation observes an uncommitted candidate; a ticket records the provider generation it was made from; after `commit` succeeds or `resolve` returns `committed` the candidate becomes authoritative; after a failed commit or `aborted` the authoritative state is the one immediately before the candidate was prepared, including every mutation already completed under the coordinator, never an older receive checkpoint; a `retry` or `reject` candidate never replaces the authoritative state, and a failed or timed-out `openCandidate` is discarded or rolled back before any other provider mutation resumes; a late result after a timeout never reactivates an abandoned candidate. The caller makes each provider mutation recoverable before its effect leaves the process (for `seal`, before returning the ciphertext, which the SDK stores and publishes only after its `put`) and coordinates that checkpoint with receive commits; this covers MLS state only, with no outbox resume and no recovery of interrupted invitations. A new session is added to the caller's peer bindings before it is used for reception. For the shipped managed implementation G3 permits only confined copies of current live authority and reapplication; generic persisted restore is archive-only. The caller may record its own peer-binding changes in the unit that `commit` makes durable; their form is not part of this interface.

### 8.3 Signing and identity port (`ports.identity`)

| Method | Input | Success return |
| --- | --- | --- |
| `getPublicKey()` | — | lowercase 64-hex string |
| `sign({ digest })` | 32-byte `Uint8Array` | 64-byte `Uint8Array` signature over `digest` |

- Secret key material never crosses this interface. The SDK never receives, stores, logs, derives or exports a secret key, and it never constructs a transport object that requires one. `NostrTransport` is not imported by the lane: it signs internally with a secret key it is given and, without one, emits an all-zero signature that relays are expected to reject, so it is not usable with this port. The delivery layer instead builds each SDK-internal outbound event, computes its digest, obtains the signature from `identity.sign`, and publishes the signed event through `RelayPool`.
- The SDK calls `getPublicKey()` once in `start()` and uses that value for the client's lifetime. A different value later is not observed.
- The SDK does not verify the meaning of a signature beyond what `C-DLV` specifies for inbound structures. `sign` is used only for SDK-internal outbound structures of this version.
- The identity is whatever the caller injects. It is not a Milestone 4 per-case identity or return capability.

Optional identity invitation methods, all-or-none with the three session methods:

| Method | Input | Success return |
| --- | --- | --- |
| `giftWrap({ rumor, recipient })` | closed unsigned rumor and lowercase recipient key | event object |
| `unwrapGift({ event })` | received gift-wrap event | closed `{ rumor, sealSigner }` |

The caller MUST implement a kind-1059 NIP-59 wrap for `recipient`, a kind-13 seal signed by its identity key, a fresh wrapping key and NIP-44 v2, and reverse that construction with the authenticated seal signer. The SDK receives no secret key and implements none of those cryptographic operations. Before publication it checks only the wrap shape, kind, exact `p` tag and content bound, without outbound signature self-verification. It checks inbound id and signature before unwrapping. A malformed or oversize `giftWrap` return is `E_SDK_IDENTITY_FAILED`; `unwrapGift` failures only ignore that candidate. Cleartext test wrapping provides no confidentiality.

### 8.4 Clock and randomness

| Port | Methods |
| --- | --- |
| `clock` | `now()` → finite number of milliseconds; `setTimer(callback, delayMs)` → opaque handle; `clearTimer(handle)` |
| `random` | `nextUint32()` → integer in `[0, 2^32)` |

They exist so that timing and backoff jitter are deterministic in tests. They are not security inputs; `deliveryId` generation is not required to use them. A clock or random function that throws or returns an invalid value is `E_SDK_INTERNAL` for the affected operation and moves an affected item to its applicable terminal failed state.

### 8.5 Receive-state port (`ports.receiveState`)

Optional (§4.1): all seven methods or none, and with it the receive session methods of §8.2. Without it nothing in this section applies and the client behaves as interface 0.3.1 plus `eventId`, `acknowledgeMessage` (`E_SDK_NOT_CONFIGURED`) and the enlarged closed sets; the default of §2 bound 2 holds. With it, the **conditional durable-receive exception** of §2 bound 2 applies: every admitted inbound kind-4741 event whose `stage` has completed durably stays recoverable locally across stop, restart and crash; no event id whose outcome was durably committed is passed to `openCandidate` again; every committed application result is redelivered until it is acknowledged. The exception holds only under the caller semantics of §8.2 and this section, which the SDK cannot verify; it covers kind 4741 only and never an outbound item.

The scope literal is `styx-m3-delivery/4741/wire-0.3.0`; the only snapshot schema is `styx-m3-receive-state/v1`. Every call is bounded by the port-call timeout and its return validated; the SDK issues at most one write at a time, in issue order. Each of the five write methods carries a fresh `operationId` (32 lowercase hex digits from `randomBytes(16)`, never reused within the client) and `revision`, the last revision the SDK adopted; `resolve` generates none.

| Method | Input | Success return |
| --- | --- | --- |
| `load({ identity, scope })` | own public key, scope literal | closed snapshot `{ schema, identity, scope, revision, storedBytes, cursors, pending, ready, acknowledged, receiptsDue, seen }` |
| `stage({ operationId, revision, event })` | `event` = `{ eventId, sender, ciphertext, receiptRequested }` | `{ revision, storedBytes }` |
| `commit({ operationId, revision, eventId, ticket, result })` | `result` = `{ type: 'application', sender, payload, receiptDue }` or `{ type: 'rejected' }` | `{ revision, storedBytes }` |
| `ack({ operationId, revision, eventId })` | id of a `READY` entry | `{ revision, storedBytes }` |
| `receiptDone({ operationId, revision, eventId })` | id of a receipt obligation | `{ revision, storedBytes }` |
| `commitCursor({ operationId, revision, relay, generation, syncedUntil })` | DIRECT: exact `config.relays` string; Tor: canonical endpoint identity of §4.6; pool number of `C-DLV` §5.4, whole seconds | `{ revision, storedBytes }` |
| `resolve({ operationId })` | the `operationId` of an earlier `commit` whose result is uncertain | `{ status: 'committed', revision, storedBytes, result }` or `{ status: 'aborted', revision, storedBytes? }` |

A method may instead return a closed `{ code }`: `load` with `E_SDK_RECEIVE_STATE_FAILED` or `E_SDK_RECEIVE_STATE_INCOMPATIBLE`; `stage`, `ack`, `receiptDone` and `commitCursor` with `E_SDK_RECEIVE_STATE_FAILED` or `E_SDK_RECEIVE_STATE_CONFLICT`; `commit` with those two or `E_SDK_RECEIVE_STATE_CAPACITY`; `resolve` with `E_SDK_RECEIVE_STATE_FAILED`. Every `revision` and `storedBytes` is a non-negative safe integer; the SDK adopts those of each success. A write return that is neither its success shape nor one of its codes (a throw, rejection, timeout, malformed value or another code) is an uncertain result: the write may or may not have taken effect. A value outside a closed set of this document in a closed slot is `E_SDK_UNKNOWN_CODE` (§5.3).

Port semantics (caller requirements): `load` is called once in each `start()`, before any relay connection; before it returns, the caller restores its MLS checkpoint and peer bindings. It returns `E_SDK_RECEIVE_STATE_INCOMPATIBLE` for another identity, scope or unknown schema, or a snapshot it finds semantically inconsistent (for example a peer binding whose session cannot be loaded). A missing snapshot is a valid empty state (`revision` 0, empty arrays) only if the caller says so explicitly. `stage` makes a durable `PENDING` entry keyed by event id, idempotent per id. `commit` makes durable, atomically as one unit, the session state bound to `ticket` (including any peer-binding change the caller made under the candidate), the entry's new state (`READY` for an application result, `REJECTED` otherwise), its receipt obligation and the seen mark; `E_SDK_RECEIVE_STATE_CAPACITY` guarantees that nothing was written. `ack` atomically removes the payload from the active state and from every later `load`, keeps the seen mark and adds the id to `acknowledged`. `receiptDone` removes the receipt obligation. `commitCursor` records a cursor that has passed the complete barrier of `C-DLV` §5.4; it may be lower than the stored value only in the clock-skew case. `resolve` is read-only and repeatable and answers only for the named `commit`: `committed` carries exactly that commit's closed `result`, `aborted` is returned only when that commit can no longer take effect, and the caller retains the resolution at least until the next successful `load`. A write against a revision other than the current one returns `E_SDK_RECEIVE_STATE_CONFLICT`. One client owns one receive state; a second writer is unsupported. `storedBytes` is the logical size of the active durable receive state (pending ciphertext, ready payloads, receipt, seen and acknowledged records, cursors, MLS checkpoint and peer-binding data), not a physical file or journal size.

Snapshot records are closed plain objects with own data properties, in genuine arrays: `pending` `{ eventId, sender, ciphertext, receiptRequested }` in stage order; `ready` `{ eventId, sender, payload, receiptDue }` in commit order; `receiptsDue` `{ eventId, sender }`; `cursors` `{ relay, syncedUntil }`; `seen`, the ids of every durable kind-4741 entry in any state (`PENDING`, `READY`, acknowledged, `REJECTED`); `acknowledged`, the ids of acknowledged application results only. The SDK checks: `schema`, `identity` and `scope` exactly (else `E_SDK_RECEIVE_STATE_INCOMPATIBLE`); `seen` holds distinct 64-hex ids; `pending`, `ready` and `acknowledged` are disjoint subsets of `seen` without repetition; senders are 64-hex; `ciphertext` is a non-empty and `payload` any `Uint8Array`; flags are booleans; each `receiptsDue` entry names either a `READY` entry with `receiptDue` true and the same sender, or an acknowledged id; `cursors` relay strings are distinct and `syncedUntil` is a non-negative safe integer. Any other violation is `E_SDK_RECEIVE_STATE_FAILED`. A cursor is matched by profile: DIRECT compares its `relay` byte-for-byte with the configured
string; Tor compares its canonical `relay` against the canonical endpoint identities obtained from
`config.relays` by §4.6. Tor writes only that canonical identity in `commitCursor` and the snapshot,
and introduces no alternative stored key. On `load`, after ordinary snapshot shape, distinct-string
and time validation, any cursor key absent from the current canonical endpoint set is ignored,
including a valid historical DIRECT key whose onion URL omits its default port. The snapshot does
not identify its writer's transport profile: such an unused historical key MUST NOT be rejected
as a noncanonical Tor key or cause the entire `start()` to fail. Used keys compare exactly with the
current canonical identities; no historical key is normalized, aliased or rewritten. Thus omitted versus explicit default port in successive Tor configurations preserves the
same stored key and cursor; DIRECT string behavior is unchanged. A genuinely new relay has no cursor.
This changes no public event field: `RECEIVE_STATE_CLOCK_SKEW.relay` remains the exact current
configured string of §7, in both profiles; the stored-key identity is not substituted in that event.

Quotas (`config.receive`, §4.1) count the entries returned by `load` plus later writes. New admission stops while `PENDING` entries reach `maxPending`, `READY` entries reach `maxUnacknowledged`, `seen` reaches `maxSeen`, the latest adopted `storedBytes` reaches `maxStoredBytes`, or after a `commit` refused for capacity until the next successful `commit` or `ack`. The write that crosses a limit completes; nothing is deleted; `RECEIVE_STATE_CAPACITY` is emitted once per crossing and again only after the state has dropped below every limit. Reaching `maxSeen` is persistent saturation: no caller compaction may drop tombstones still required.

Fail-stop. Any definite refusal or uncertain result of `stage`, `ack`, `receiptDone` or `commitCursor`, and a `commit` refused with `E_SDK_RECEIVE_STATE_FAILED` or `E_SDK_RECEIVE_STATE_CONFLICT`, freezes the receive state for the rest of the client's lifetime; recovery needs `shutdown()` and a new client whose `start()` completes a successful `load`. An uncertain `commit` pauses it: `resolve` is called at once and then at every periodic pass of `C-DLV` §7.4; `committed` adopts the revision and applies the committed result, `aborted` adopts the revision and leaves the entry `PENDING`, and either returns to the normal condition; a failed `resolve` keeps it paused. A `commit` refused with `E_SDK_RECEIVE_STATE_CAPACITY` neither pauses nor freezes: the entry stays `PENDING` and the quota rule applies. While paused or frozen, nothing is admitted or opened, no cursor is committed, no receipt publication starts, `acknowledgeMessage` returns `E_SDK_RECEIVE_STATE_FAILED`, and `send`, `publishKeyPackage`, `invite` and `acceptInvite` return it before any storage, provider or network mutation (§4.2). `RECEIVE_STATE_FAILED` reports each entry into the condition once. Nothing ever falls back to the path without the port.

The inbound flow is fixed by `C-DLV` §5.4 and §7.4: kind 4741 only, de-duplicated against the durable `seen` set; admission requires `isKnownSender` `true` and no quota reached, and an event not admitted is neither staged nor opened, emitted, receipted or remembered; then `stage`, `openCandidate` and, for `application` or `reject`, `commit`; `retry` leaves the entry `PENDING` for a later bounded retry. A recovery pass in `start()`, after `load` and before the first relay connection, opens every loaded `PENDING` entry once in stage order. A receipt obligation is committed with an application result whose event requested one, published only after a reserved listener was invoked with the entry (§7.1), at most once per run, and removed by `receiptDone` after the first observed `OK true`; opening a message again to build a receipt is forbidden. Kind 4742 keeps its existing path. At `shutdown()` admission stops at the synchronous call, no new candidate or commit starts, a commit already issued completes and the next `load` shows its outcome, every uncommitted entry stays `PENDING`, and the open unit, the write chain and a receipt in progress are awaited within the existing settle bound of two port-call timeouts before relay disposal (a unit not settled by then stays `PENDING`).

At rest (caller requirement): the port holds ciphertext, plaintext until `ack`, MLS state, peer bindings and receive metadata, all of which the caller encrypts at rest. At `ack` the payload leaves the active state and every later `load`; physical erasure from journals, snapshots, backups or media is not claimed unless an atomic compaction has completed, and no secure-erase guarantee is given.

## 9. Exact allowed imports

This section is the upper bound for every lane module under `styx-js/src/sdk/**` and every lane test under `styx-js/test/sdk/**`, except the preview tests under `styx-js/test/sdk/flegias-preview/**` and the preview files under `styx-js/examples/flegias-preview/**`. The preview's imports are fixed by its own contract within the scope record's `importRule` (which also lets preview files import other preview files and Node and browser built-ins); this document neither widens nor narrows them. Each card contract enumerates its own exact subset; nothing outside this table may be imported, and dynamic `import()` and `require()` of any specifier outside it are forbidden as well.

| Specifier (resolved path) | Imported names | Allowed in | Purpose |
| --- | --- | --- | --- |
| `styx-js/src/sdk/**` lane modules present at the importing card's base or in its own allowlist | any of their exports | `src/sdk`, `test/sdk` | composition |
| `styx-js/src/utils.js` (unchanged) | a subset of its existing exports, only: `EventEmitter`, `uuidv4`, `bytesToHex`, `hexToBytes`, `utf8Encode`, `utf8Decode`, `randomBytes`, `constantTimeEqual`, `concatBytes`, `bytesToBase64`, `base64ToBytes`, `secureZero` (its other exports, `uint32BE` and `readUint32BE`, are not allowed) | `src/sdk`, `test/sdk` | helpers |
| `styx-js/src/transport/transport-interface.js` (unchanged) | `TransportInterface`, `TransportState`, `TransportMessage` | `src/sdk`, `test/sdk` | existing transport types |
| `styx-js/src/transport/nostr-transport.js` | `RelayPool` | `src/sdk`, `test/sdk` | relay access; the separately authorized profile implementation adds the socket seam; delivery uses only the calls C-DLV §5 permits |
| `@noble/hashes/sha256` (declared runtime dependency) | `sha256` | `src/sdk`, `test/sdk` | digest of SDK-internal structures, outbound and inbound (including the digest checked by inbound signature verification) |
| `@noble/hashes/hmac` (additional subpath of the same declared runtime dependency) | `hmac` | `src/sdk` | HMAC-SHA-256 of the isolation credential of §4.5 |
| `@noble/hashes/sha3` (additional subpath of the same declared runtime dependency) | `sha3_256` | `src/sdk`, `test/sdk` | onion v3 checksum of §4.6 |
| `@noble/curves/secp256k1` (declared runtime dependency) | `schnorr` | `src/sdk` for `schnorr.verify` only; `test/sdk` also for key generation and signing inside test identity ports | inbound signature check; test keys |
| `@jest/globals` (declared development dependency) | `describe`, `test`, `it`, `expect`, `beforeAll`, `beforeEach`, `afterAll`, `afterEach`, `jest` | `test/sdk` only | test runner |
| `ws` (existing development dependency, retained alongside the future optional peer) | `WebSocket`, `WebSocketServer` | `test/sdk` only | loopback relays started inside the test and a `WebSocket` implementation for Node |
| Node built-ins `node:assert`, `node:events`, `node:net`, `node:http`, `node:timers`, `node:timers/promises`, `node:crypto` | any | `test/sdk` only | test harness |
| `styx-js/src/transport/tor/**` (the public `./tor` subpath) | `createTorSocketFactory` | the `./tor` subpath's own files and `test/sdk` | the Tor SOCKS5 socket factory of §4.4; imported by no module under `styx-js/src/sdk/**` |
| `ws` (declared optional peer dependency, exact version fixed below) | `WebSocket` | `styx-js/src/transport/tor/**` and `test/sdk` | RFC 6455 framing; without the installed peer adapter construction throws `E_TOR_DEPENDENCY_MISSING` at §9.2, while import succeeds |
| `ws/package.json` | `version` data only | `styx-js/src/transport/tor/index.js` only | synchronous exact-peer check of §9.2 |
| Node built-ins `node:net`, `node:tls`, `node:crypto`, `node:buffer`, `node:stream`, `node:module` | any (`node:module` only for `createRequire`) | `styx-js/src/transport/tor/**` only | SOCKS5h transport and synchronous optional-peer loading of the adapter |
| Web/runtime globals `WebSocket`, `crypto.getRandomValues`, `AbortController`, `AbortSignal`, `setTimeout`, `clearTimeout`, `Date`, `TextEncoder`, `TextDecoder`, `Uint8Array`, `Promise`, `queueMicrotask` | — | `src/sdk`, `test/sdk` | runtime; `WebSocket` construction is DIRECT without a factory only |

G3 adds only the following named imports from
`styx-js/src/crypto/mls/archive-only.js` (Issue #599):

| Exact importing file | Exact permitted names |
| --- | --- |
| `styx-js/src/sdk/client.js` | `isArchiveOnly`, `linkContainment` |
| `styx-js/src/sdk/invite.js` | `isArchiveOnly` |
| `styx-js/src/sdk/delivery/outbox.js` | `isArchiveOnly` |
| `styx-js/src/sdk/delivery/receipts.js` | `isArchiveOnly` |
| `styx-js/src/sdk/delivery/receive-state.js` | `isArchiveOnly` |
| `styx-js/test/sdk/g3-archive-only.test.js` | `markArchiveOnly`, `isArchiveOnly`, `linkContainment`, `assertEmissionAllowed`, `RecoveryRequiredError` |

No namespace, default or dynamic import is permitted by these rows. All other files,
crypto symbols and directory permissions remain forbidden. The G3 SDK test retains only
the pre-existing lane, utils and package rows in addition to this exact exception; it has
no filesystem, raw-WASM or reference-tree permission. The specifically allowlisted
engine/session/chat/reference files and tests may use those policy names as needed.
Outside the scanned lane, the allowlisted tests retain Node fixture, local-copy mutation
and crash duties; raw WASM bypass controls belong to the crypto test.

The one test `styx-js/test/sdk-mls/invite-mls.test.js` additionally imports only the exact names granted by #317/6316724633 and #525: Jest lifecycle/test names; `MlsEngine` from the engine with confined live validation; `readFileSync` from `node:fs` solely for immutable WASM; `WebSocket`/`WebSocketServer`, `schnorr`, `sha256`, allowed utils and the SDK entry point. It owns its loopback harness. No other file gains crypto or filesystem access. `invite.js` uses only the contract's exact relay/retry, utils, sha256 and verify-only Schnorr imports.

The M3-RECEIVE-2 reference adapter `styx-js/reference/receive-state/**` and its tests `styx-js/test/sdk-receive/**` (contract #570, scope extension #400/6723784844) lie outside the lane trees and are imported by no lane module. Beyond their own files they import only: `MlsEngine` and `MlsBindingError` from the unchanged `styx-js/src/crypto/mls/mls-engine.js`; `isMlsApplicationMessage` from the unchanged `styx-js/src/crypto/mls/mls-session.js`; the confined `validateWelcome` and `previewApplication` engine operations (G3 replaces the adapter raw-group route), and the immutable vendored wasm bytes read as a file; the Node built-ins `node:crypto`, `node:fs`, `node:fs/promises`, `node:path` and `node:os`, `node:child_process` in `crash.test.js` only, and the `Buffer` global; and, in the tests only, the SDK entry point, the allowed utils, `schnorr`, `sha256`, `WebSocket`/`WebSocketServer` and the Jest names of this table. Every provider mutation goes through `MlsEngine` and `MlsSession`. No other file gains crypto or filesystem access through this exception.

Rules:

- Modules under `styx-js/src/sdk/**` import no `node:` built-in. They run unchanged in a browser, and in Node only when the host provides a global `WebSocket` (Node 18 does not); a test that needs `WebSocket` in Node supplies it from `ws`. The Tor adapter under `styx-js/src/transport/tor/**` is the single Node-only component: it is the only file tree allowed to import `node:` built-ins and the `ws` peer, and no module under `styx-js/src/sdk/**` imports it, the `./tor` subpath or any part of it. The isomorphic core therefore stays free of the Tor adapter and of every Node built-in.
- Apart from the exact G3 policy rows above, no module or test imports `styx-js/src/storage/**`, `styx-js/src/crypto/**`, `styx-js/src/config/**`, `styx-js/apps/**`, any other file under `styx-js/src/transport/**`, or any other export of the two allowed transport files, including `OutboxWorker`, `TransportFailover`, `WebRTCTransport`, `BroadcastChannelTransport` and `NostrChatTransport`.
- A factory client needs no host `WebSocket` global: with `transport.socketFactory` present the SDK opens
  no socket through the global constructor, so the Node 18 limitation above applies only to a client
  without a factory.
- The future manifest adds exactly two subpaths: `./sdk` → `./src/sdk/index.js` and `./tor` →
  `./src/transport/tor/index.js`. It preserves all five original exports and their targets:
  `.`, `./crypto`, `./ledger`, `./transport` and `./storage`. The `./tor` support floor
  `>=20.0.0` is a selected support/qualification policy, not a technical consequence of `node:net`
  or `ws` (the pinned peer declares Node `>=10.0.0`). The core floor remains `>=18.0.0`.
  The exact `ws@8.21.0` peer is selected as a reproducible qualification target at the lower
  endpoint of the base manifest's already declared `^8.21.0` development dependency. Pinning
  removes semver drift from adapter construction and the with/without-peer installation proof;
  it does not assert that this is a latest, audited or already-qualified version.
- Two installation checks are required of the implementation package, both from a private local
  tarball and never from a registry publication: one clean install with the peer present, which must
  reach the covered client through `./sdk` and the factory through `./tor`; and one clean install without
  the peer, in which `./sdk` still resolves, importing `./tor` succeeds and calling its factory
  constructor fails synchronously with `E_TOR_DEPENDENCY_MISSING` (§9.2), with no global WebSocket
  fallback. No browser bundle of the adapter is produced or exported.
- Test files may import test files in their own card's allowlist. No shared test-helper file exists outside a card's allowlist.
- No new runtime or development dependency, vendored WASM change, cryptographic dependency pin change or ciphersuite change is allowed. The `@noble/hashes/hmac` and `@noble/hashes/sha3` rows add subpaths of an already declared runtime dependency. This document changes no manifest. The separately authorized adapter implementation adds both subpaths above, retains the existing `ws` development dependency and additionally declares `peerDependencies` as exactly `"ws": "8.21.0"`, and sets `peerDependenciesMeta` to include exactly `"ws": { "optional": true }` for that peer. The lockfile records those changes without unrelated updates. The core `engines.node` stays `>=18.0.0`; the adapter support floor must be confirmed by future qualification and changed only by a new act if it cannot be confirmed.
- Lane tests connect only to loopback relays they start inside the test; preview and examples stay loopback-only. A non-loopback relay test string, using an RFC 6761 `.test` or `.invalid` host or a non-loopback IP literal, may appear only when assembled at run time from its parts and is never connected to. No module under `styx-js/src/sdk/**` contains a relay URL literal, relay host name, default list or fallback relay; callers alone supply hosts and endpoints under §4.1.

### 9.1 Closed reachable import inventory

At the recorded base, both `client.js` and `invite.js` call `createRelaySet`, which calls
`createPool`, constructs a real `RelayPool` and reaches `RelayPool.connectAll` and
`new WebSocket(url)` in `nostr-transport.js`. The fake pool override is not the public socket
port. The future factory path must replace every global socket/state dependency on its covered
branches, including reconnection, while retaining the real pool with the socket seam.

The repository-file closure reachable from `styx-js/src/sdk/index.js`, including the entry file,
is exactly the following 15 files. This inventory is derived from the recorded base
`07fe3d3c9fd79ee48140eb3689fd5e4b8df5518f`; it includes the containment module already in the
closure and does not grant access to any other cryptographic implementation.

```text
styx-js/src/crypto/mls/archive-only.js
styx-js/src/sdk/client.js
styx-js/src/sdk/delivery/catch-up.js
styx-js/src/sdk/delivery/outbox.js
styx-js/src/sdk/delivery/receipts.js
styx-js/src/sdk/delivery/receive-state.js
styx-js/src/sdk/delivery/relay-pool.js
styx-js/src/sdk/delivery/retry.js
styx-js/src/sdk/index.js
styx-js/src/sdk/invite.js
styx-js/src/sdk/relay-url.js
styx-js/src/sdk/wire-version.js
styx-js/src/transport/nostr-transport.js
styx-js/src/transport/transport-interface.js
styx-js/src/utils.js
```

The exact reachable package-specifier set at that base is
`{ @noble/curves/secp256k1, @noble/hashes/sha256 }`. Package specifiers are inventory leaves,
not an excuse to omit another reachable repository file. For the completed 0.5.0 implementation,
the repository-file set remains exactly those 15 and the package-specifier set becomes exactly
`{ @noble/curves/secp256k1, @noble/hashes/sha256, @noble/hashes/hmac, @noble/hashes/sha3 }`.
Credential derivation stays in the existing `client.js`, URL checks in the existing `relay-url.js`,
and cancellation uses global `AbortController`/`AbortSignal`; no additional core module is planned.
The only new adapter module fixed here is `styx-js/src/transport/tor/index.js`, outside this
closure. Any further module or specifier needs a prospective exact contract amendment.

Future conformance must compare closure **equality**, not containment in a directory allowlist.
`sdkImportClosureExact` checks static imports/re-exports and every permitted dynamic import/require
edge, fails on an unresolved edge and on any extra or missing file/specifier, and separately checks
that no Tor subtree, chat, failover, WebRTC, push, facade or fetch-performing loader is reachable.
`torRuntimeNetworkTraps` independently traps global `WebSocket`, `fetch`, `RTCPeerConnection` and
`node:dns` entry points and requires zero calls on the covered Tor paths, including invitations,
catch-up, reconnection, replacement, incoming offers and failover reactivation. Static closure alone
does not prove runtime branch exclusion: the permitted transport file also defines excluded exports.

The explicit excluded entry-point inventory includes `StyxChat`, `SovereignLedger`, `PushRegistrar`,
`WebRTCTransport`, `NostrTransport`, raw `RelayPool`, `TransportFailover` and `OutboxWorker` from
`src/index.js`, plus `NostrChatTransport` and `BroadcastChannelTransport`. Applications must not
instantiate these as part of the covered client. Caller storage/identity/session/receive ports,
the reference adapter, direct raw imports, WASM and loaders are outside this transport attestation.
The internal use of the permitted `RelayPool` export through SDK wiring remains in scope.

### 9.2 Synchronous adapter construction and dependency errors

`createTorSocketFactory({ proxyHost, proxyPort })` is synchronous and returns the closed object
`{ createSocket }`, or throws an `Error` with an own read-only `code` in the closed set
`{ E_SDK_INVALID_CONFIG, E_TOR_DEPENDENCY_MISSING }`. These are adapter-constructor errors,
not SDK result envelopes and not new members of `SdkResultCode`. Error text is fixed and contains
no input, credential, path, host, upstream error, stack copied from a dependency or other diagnostic.

Importing `./tor` does not load or resolve `ws` and succeeds without that peer on a supported Node
runtime. Construction first validates a closed plain input with exactly the two required own data
properties: `proxyHost` is exactly `127.0.0.1` or `::1`, and `proxyPort` is a safe integer in
1–65535. Unknown fields, accessors, missing values or invalid types throw `E_SDK_INVALID_CONFIG`
before dependency resolution; invalid inputs therefore take precedence over a missing peer.
After validation, `createRequire` from `node:module` synchronously loads `ws` and its version data.
A missing, unusable or non-8.21.0 peer throws `E_TOR_DEPENDENCY_MISSING` at this construction call,
never later at first socket use. Other internal construction faults map to `E_SDK_INVALID_CONFIG`.
Both success and failure perform zero DNS lookups, socket opens or network requests. There is no
global constructor fallback. This does not change `createStyxClient` or its never-throw envelope.

**Socket-call input refusal.** The reference adapter's returned `createSocket` first requires the
canonical onion endpoint identity of §4.6 in both `url` and the identical `context.relayUrl`, the
frozen exact context of §4.4, and an `isolationKey` of exactly 43 ASCII base64url characters with
no padding. Any violation, including use with DIRECT inputs, synchronously throws an `Error` with
fixed input-free text and own read-only `code: E_SDK_INVALID_CONFIG`, before allocating a socket,
performing DNS/I/O or invoking a callback. This is §4.4's structural factory refusal, not a new
SDK result or transport cause; its aggregation remains §5.5. Valid calls still obey no-event-before-
return and every ownership/cleanup requirement. Constructor success does not waive per-call checks.

## 10. Non-claims and gates

The SDK is experimental, internal to the repository, not audited, not a product and not authorized for sensitive use. Third-party relays see public keys, the `p`, `e`, `v`, `n` and `r` tags, timing and sizes; in DIRECT they also see the client network address, and they may store, refuse or drop events. A listed host may resolve to any address, including private or loopback; no DNS policy or TLS pinning is provided, and host WebSocket TLS validation is not attested. It claims no exactly-once delivery, ordering, cross-restart reliability, durable persistence, payload confidentiality beyond the injected session port, identity hiding, unlinkability, padding, timing protection, onion routing or metadata protection. With `ports.receiveState`, the conditional durable-receive exception of §2 bound 2 and §8.5 is the only cross-restart claim; it rests on caller semantics the SDK cannot verify, and it claims no completeness, no global ordering and no exactly-once application effect. Relay acceptance and recipient receipt are distinct, and neither proves that a person read a message.

These statements stay in force verbatim:

- "Styx is under active development and has **not** completed an independent security audit. Do not use current builds for sensitive, high-risk, or life-critical use."
- "C0.3 remains `NO-GO` for implementation alignment, demo, product, and sensitive use."

**Tor profile (§4.4–§4.6).** The Tor profile is a transport profile, not a security claim. It covers
exactly one entry point (`createStyxClient` on Node), one profile (`TOR_SOCKS5_ONION`), one reference
adapter and one verified instance. All properties in this paragraph are requirements for future
implementation and qualification; this candidate supplies no runtime evidence. It makes no promise about the whole process, the application or
the machine, and it does not claim that the covered client cannot be identified, correlated or
observed. Application confidentiality remains exactly what the injected session port provides. What
the profile can prove is bounded: no global socket constructor is reachable on the covered path, a
URL the profile forbids is rejected before any attempt, no fallback is taken during start-up,
invitation, catch-up, reconnection or pool replacement, and no local resolver, WebRTC, STUN, fetch or
push is used on the covered path. It cannot certify an arbitrary port implementation, the caller's
application, the installation, authenticity or configuration of a Tor instance, a controller, or the
availability, moderation and retention behaviour of a relay.

The future qualified Node path must route relay connections through the reference SOCKS proxy,
pass onion names to it without any local lookup and take no direct route when it is unavailable.
The intended bounded network-address property concerns what the relay and its hosting observe,
not the whole process: the guard and local observer still see the device IP and Tor use. Tor does
not eliminate timing correlation or observation of both ends. The onion-only no-Internet-exit
condition depends on every instance prerequisite of §4.5, including absence of applicable address
mappings. None of these properties is established by this documentation change.

The following is the field-by-field disclosure matrix owned by this section. It describes visibility,
not an additional wire field or a changed protocol. Here **relay** means the recipient relay and its
hosting operator; an application endpoint/participant can also retain everything it receives.
**Event lifetime** means the immutable signed structure: relay, participant and backup retention is
unbounded by this SDK, including after an advertised expiration or local deletion. **Rotation** says
what changes the field, not a promise that changes prevent correlation. The later user-facing
documentation must preserve this matrix and its limits rather than replace them with a generic
transport claim. No row attributes a mitigation to Tor except the separately qualified, bounded
network-address property above. Every relay sees the full filter in its own REQ, not the entire
configured relay set known to the client; comparing relays may correlate their own observations.

| Field / observation | Observer | Purpose | Lifetime / retention | Rotation | Cardinality / scope | Correlation | Mitigation / residual limit |
|---|---|---|---|---|---|---|---|
| Delivery/receipt author `pubkey` | Relay, recipients and holders of the event | Signed event author | Event lifetime; identity reuse can span events | Controlled by injected identity port; no automatic SDK rotation | One author per event; one identity may author many | Equality joins publications, receipts and later sessions | Tor does not hide it; identity policy belongs to caller |
| Recipient `p` / subscription `#p` | Relay and event/filter holders | Route/filter recipient | Event lifetime or REQ observation; relay can retain either | Changes when addressed recipient changes, not on Tor reconnect | Recipient target per message/receipt; filter can select targets | Joins sender/recipient relationships and subscription interests | No transport mitigation for the tag or filter |
| Delivery/receipt `kind` 4741/4742 | Relay and event holders | Distinguish message from receipt | Event lifetime | Fixed by event role, not rotating | One kind per event; repeated across all events of that role | Reveals traffic role and receipt patterns | No padding or role hiding supplied |
| Delivery/receipt `created_at` | Relay and event holders | Client-generated event timestamp | Event lifetime | Recomputed from caller clock when a structure is built; not relay time | One timestamp per event; several can be equal | Supports timing, ordering and cross-relay comparisons | No timestamp rounding beyond specified seconds, delay or anti-correlation claim |
| Serialized event/content size | Relay; local/network observers see traffic sizes with transport overhead | Carry payload or empty receipt content | Event observation; retained copies remain measurable | Changes with structure/payload; identical copies stay equal | Per frame/event, aggregatable by connection and identity | Size matching and content-class inference | No SDK padding or size-hiding claim; payload protection is injected-port property |
| Event/frame counts | Relay, local/network observers, participants | Traffic volume observable from operation | Observation interval and any retained logs | No rotation; new traffic extends counts | Per connection/identity/interval and aggregate | Activity, retries, fan-out and receipt-pattern correlation | No cover traffic, rate-hiding or relay-retention control |
| `v` tag | Relay and event holders | Wire-version discrimination | Event lifetime | Changes only under separately authorized wire evolution | One version tag per covered message/receipt; shared by many | Protocol/client-population fingerprint | Interface-version selection does not conceal or change the wire tag |
| `n` tag | Relay and event holders | Nonce in signed message/receipt structure | Event lifetime | Fresh random value when a new event structure is built; not per copy of that event | One nonce per structure; retransmitted copies may repeat it | Equality links identical structures; a fresh value hides no author/timing relation | No unlinkability claim; no nonce or wire change introduced here |
| Conditional message `r` | Relay and event holders | Request a recipient receipt | Event lifetime | Present for the specified receipt mode, absent otherwise | At most the specified flag in a covered message | Discloses requested receipt behavior | Receipt mode is not hidden by transport |
| Receipt `e` | Relay and event holders | Reference the received event | Event lifetime | Set to the acknowledged event, not randomized | One linked event per receipt; many observations can share a target | Directly joins receipt to received event | Receipt proves neither reading nor recipient-device persistence |
| Event `id` and `sig` | Relay and event holders | Signed-structure identifier and signature | Event lifetime | A changed structure has its own identifier/signature; exact copies preserve them | Per signed event | Identical-event matching across relays and repetitions | Transport does not remove identifiers or alter signature policy |
| KeyPackage `kind` 4743 and publisher `pubkey` | Relay and event/filter holders | Publish/select signed pairing material, including a remote selected author | Event lifetime; local expiry does not erase relay copies | Publisher governed by identity port; packages follow invitation lifecycle | Signed packages per publisher; fetch selects candidates | Joins invitation interest and publisher activity | Public signed event; payload/session protections are not Tor properties |
| KeyPackage `expiration` | Relay and event holders | Advertise package acceptance lifetime | Event lifetime even after the advertised expiry | Set for each published package | Specified expiration tag per package | Reveals validity window and approximate activity | Validation enforces acceptance rules, not deletion or metadata hiding |
| Invitation outer `kind` 1059, wrapper `pubkey`, recipient `p` | Relay and outer-event holders | Deliver wrapped Welcome to invitee | Event lifetime | Wrapping identity/contents supplied by injected gift-wrap port; SDK attests no concealment or rotation | Outer event and recipient target for each invitation publication | Recipient, size and timing still link activity; repeated outer structures match | Any protection of inner author/Welcome belongs to the injected port, never Tor |
| Inner Welcome/rumor author, peer and session data | Injected wrapping port and authorized unwrapping participant; others only to the extent exposed by that port | Establish/validate intended peer and session | Caller/participant state and retained copies, not bounded by transport | Controlled by invitation/session ports | Per candidate and accepted invitation/session | Port or participant can correlate pairing and subsequent activity | No SDK confidentiality assurance for injected wrapping; peer validation is not metadata concealment |
| Delivery subscription identifier | Relay and request holders | Associate REQ with matching EVENT, EOSE and CLOSED frames; the covered RelayPool exposes no CLOSE operation | Active subscription; retained observations can outlive it | Without `ports.receiveState`, one identifier is shared across all pools of the client; with the port, each pool uses `<base>.<n>`, where `n` counts generations per relay | Per-client shared ID without the port; per-relay generation variant with it, so equal generation numbers across relays can still share an ID | Joins frames in one pool and may directly join observations across relays; public fields permit further matching | The conditional per-pool variant is not unlinkability; no cross-relay uniqueness is promised |
| Invitation subscription identifier | Each selected relay and colluding observers | Associate invitation fetch/accept frames | Active invitation request; logs can retain it | Invitation operation supplies the identifier; shared across its relays | One shared identifier for that invitation request across relays | Equal identifier directly correlates an invitation between comparing relays | Explicit cross-relay correlation remains; Tor does not hide it |
| Filter `authors` when present | Relay receiving the REQ, caller | Select the specified KeyPackage publisher, including a remote author | Request observation and retained logs | Selected by invitation operation; not concealed by reconnect | Requested author list in that relay's filter, not a configured relay-set list | Joins pairing interest to the named publisher | No author-interest hiding; comparing relays may join their observations |
| Filter `kinds` | Relay receiving the REQ, caller | Select event roles for delivery, receipt or pairing | Request observation and retained logs | Fixed by operation type, not Tor reconnection | Kind list required by that operation in that relay's REQ | Reveals requested traffic roles and subscription purpose | No role hiding; each relay sees its own complete filter |
| Filter `#p` when present | Relay receiving the REQ, caller | Select traffic addressed to the specified recipient | Request observation and retained logs | Follows selected recipient/identity, not Tor reconnection | Recipient list in that relay's filter | Joins recipient identity, published `p` tags and requests | No recipient-interest hiding; filter is not the entire configured relay set |
| Filter `since` when present | Relay receiving the REQ, caller | Limit replay using receive cursor | Request observation; logs/copies may retain it | Updated under cursor rules; may be absent | Optional value per request | Reveals replay horizon, possible offline interval and repeated client interest | Cursor correctness is not a privacy mitigation; no transport concealment |
| Configured relay set: delivery start, catch-up, reconnection and pool replacement | Caller and covered client know the configured set; each relay sees only its own connections/REQs, while comparing observers may aggregate observations | Choose delivery endpoints and maintain subscriptions | Configuration for the client lifetime; each pool/subscription has its own lifetime, and retained configuration/logs may outlive both | No automatic endpoint-set rotation; rebuilding a pool or reconnecting does not itself change `config.relays` | Configured endpoint list, distinct from each relay's complete REQ filter and from the currently connected subset | Reused endpoint combinations plus public fields/timing may join runs | The entire set is not a field in one REQ; Tor does not conceal the set from the caller/client or prevent aggregation by comparing observers |
| Configured relay set: KeyPackage publication, invitation fetch/publication and invitation acceptance | Caller and covered client know `config.relays`; each selected relay sees only its own operation, and comparing observers may join their observations | Select endpoints for each independent invitation relay set (§4.2) | Each invocation owns/disposes its set before resolution; configuration persists for the client lifetime and retained observations can outlive invocation disposal | A new invocation allocates an independent set but does not rotate the configured endpoint list; changes require a differently configured client | Per-invocation set derived from the configured list, separate from delivery pools; one REQ does not encode the whole endpoint set | Shared invitation subscription ID, public recipient/author and timing can correlate selected relays and later operations | Disposing a set neither erases relay logs nor conceals the client's full configuration from the client/caller; no Tor mitigation for those associations |
| Group/epoch information exposed or inferable from events, tags or session headers | Event holders/participants and relay to the extent visible or inferable; a directly transported MLS `PrivateMessage` exposes `group_id` and `epoch` to its holders | Session/group progression | Retained event and session history | Changes under injected session protocol, not Tor reconnection | Per visible header/session event; may join multiple publications | Group membership/activity and epoch progression may be inferred | No group/epoch-hiding assurance; do not infer confidentiality from opaque content alone; any additional enclosing protection is an injected-port property, not Tor |
| Arrival timing, cadence, reconnects and simultaneous publications | Relays and local/network observers; observers comparing ends | Observable transport behavior | Observation period and retained logs | Each operation adds observations; reconnect is no reset of history | Per stream and interval; aggregates across streams | Timing/size/volume and cross-end correlation | No anti-correlation, latency or cover-traffic promise |
| Reused identity across operations | Relays, counterparties and observers with those public identifiers | Application continuity | Identity lifetime plus retained history | Caller-controlled; Tor credential rotation does not rotate identity | Many deliveries/invitations/receipts per identity | Joins sessions and interaction graph | Separate upstream binding in §4.5 limits resource sharing, not public-key correlation |
| Reused storage or caller account across operations/clients | Caller, storage/account operator and compromised endpoint can associate their state; relays/counterparties only to the extent public identifiers or observable patterns expose that association, not by reading raw storage through Tor | Caller-managed application continuity, pending work and receive cursors; this SDK supplies no account system | Storage/account lifetime and retained backups/logs, not bounded by pool disposal or transport rotation | Caller-controlled storage/account policy; a new Tor credential or connection does not rotate or erase storage/account associations | Any clients, identities and operations that the caller associates with the same store/account | Persistent state, reused identifiers and application linkage may join runs even with distinct transport bindings | No Tor storage/account separation or deletion guarantee; caller isolation policy is distinct from §4.5 upstream resource separation |
| Device/web-origin compromise | Compromised endpoint/origin and its operator | Outside covered transport boundary | As long as access/copies persist | No SDK rotation can revoke copied application data | Potentially all accessible identity, state, content and metadata | Complete local histories may be joined | Endpoint/origin security is a caller prerequisite, not Tor protection |
| Authorized participant disclosure | Participant and whoever receives its disclosure | Outside SDK control | Unbounded copies and redistribution | No transport-triggered revocation of existing copies | Any content/metadata available to that participant | Content and identities can be disclosed together | Neither transport nor receipts prevent participant disclosure |

The local resolver is reached for no configured onion name; that narrow future obligation does not
remove any observation in this matrix. Relay acknowledgement proves no retention or erasure policy.

The following wordings are forbidden as product claims in this repository's public text, in English
and in Italian: "anonymous", "anonymity", "untraceable", "unidentifiable", "non tracciabile", "non
identificabile", "Tor protects metadata", "zero metadata" <!-- claims-lint: allow -->, "hides who
talks to whom", "ready for sensitive use", "production ready", "qualified", and "the relay cannot
know anything about you". An explicit negation of the same claim is permitted. The prohibition also
covers pull-request bodies and comments, task descriptions and mail. The following positive wordings
become available only after a positive qualification of the bench, and always together with the
qualification of the runtime, the covered entry point, the reference adapter and the verified
instance: "Routes relay connections through a local SOCKS5 proxy, with the name passed to the proxy
and no direct fallback."; "If the proxy is absent, start-up and invitation operations end with an
explicit error; delivery work still pending ends according to the budget or deadline, with no other
route."; "Reduces what the relay learns about the network address; it does not hide public keys,
tags, timing, sizes or correlation between events."; "Experimental, not qualified for sensitive
use.". `send()` returns `QUEUED` before the network outcome, so no synchronous failure of every
operation is promised, and an acceptance already received is preserved. Before that qualification
only the future tense is used and the open gates are declared. A relay acknowledgement proves no
retention, a recipient receipt proves no persistence on the recipient's device, and no percentile,
duration or service level is derived from the negative transport report.


Implementation of this interface (`I-SDK`) starts only after every `beforeImplementation` gate of the M3 scope record holds, including the owner hash-ratification of this exact file, of `C-DLV` and of `O-SCEN3`, and their merge into `m3/integration`.

Invitation metadata is also public: relays see KeyPackage publishers, the invitee key in `p`, sizes and timing. What the gift wrap hides is wholly a property of the injected port, not an SDK assurance. There is no Marmot compatibility or implicit migration; no service for organizations, deployment or sensitive-use permission follows.

### 10.1 Future qualification parameters and measurement campaign obligations

**Controlled qualification is distinct from a campaign.** Before any controlled adapter/bench
qualification executes, its own contract must preregister the exact four `connectTimeoutMs`,
`perRelayTimeoutMs`, `maxAttempts` and `deadlineMs` values satisfying `C-DLV` §3. They are frozen
for that execution and recorded in the later outcome report; qualification data must not be used
to retune formulas/parameters, select a favorable outcome or derive defaults. The later result
package must verbalize those exact preregistered values and any failed or incomplete gate. These
are future controlled-qualification and outcome-reporting obligations, not execution or authority
supplied by this documentation change. The separately authorized statistical campaign below is
not a replacement for them.

No timing default, percentile, success rate or service level is established by this candidate or
the negative transport report. A future dedicated campaign requires its own authorization; adapter
qualification and its fixed explicit parameters do not authorize a campaign or opportunistic tuning.
It must preregister the batch, its connection-observation count per relay, endpoint eligibility,
bootstrap state, timing parameters and estimator before execution. Measure factory invocation to
first useful frame, bootstrap separately. Include every attempt; record failures, refusals and
missing responses separately, timeouts as right-censored observations and their fraction beside the
result. A timeout is excluded from the conditional percentile, never converted into a successful
duration or omitted from the denominator.

Exclude a relay with fewer than 20 successful connections, censoring above 5%, success/attempt ratio
below 0.95, more than 25% of publications without a positive OK, or zero acceptances. Refusals and
missing answers both count as no positive OK. Declare every exclusion beside the result. At least
two eligible relays must contribute to both statistics. For each eligible relay use nearest-rank
conditional p95 at `ceil(0.95 * n_success)`, then the maximum of those p95 values, without pooling
relays. Use only positive OKs for each publish-to-OK median, then the maximum of those medians from
the same eligible relays. Success-only samples without complete attempt/censoring evidence cannot
establish eligibility, an unconditional percentile or a timing value.

The retained derivation rule has no value currently in force: connection candidate = maximum p95
times 1.5, rounded upward to 5 000 ms and floored at 10 000 ms; a result above 120 000 ms is not
derivable, never truncated. Per-relay candidate = connection candidate plus the ceiling of the
maximum OK median, rounded upward to 5 000 ms. Candidate attempts = 3; deadline = attempts times
per-relay candidate, rounded upward to 10 000 ms. Any range/constraint failure is not derivable;
do not impose a minimum deadline to rescue the result. No such candidate replaces the mandatory
explicit Tor timings or is adopted without a separate act.

### 10.2 Future browser qualification obligations

Tor Browser requires a separately authorized browser package after the Node work; it neither blocks
Node nor inherits Node qualification. It must identify exact desktop and mobile browser/OS versions
and evaluate each JavaScript security level separately. Verify the existing WASM bytes and loader,
resource loading/CSP, secure-context requirements, `ws`/`wss` mixed-content behavior, storage support,
quotas, eviction and persistence across browser lifecycle and origin changes. An HTTP onion origin
alone proves no loader compatibility. Browser WebSocket accepts URL/subprotocols and no SOCKS agent;
the Node adapter is excluded. No prototype is integrated or executed by this documentation change.
No installable PWA, background operation, closed-app receipts, push, page-launched Tor or client
onion service is promised. These are future verification obligations, not completed browser tests.

## 11. Machine-readable normative record

The JSON below is normative and closed. Prose clarifies but does not widen it. Duplicate keys are invalid.

The keys `resultCodesByVersion`, `createStyxClientCodesByVersion` and `methodsByVersion`
are authoritative for each selected client version. The unversioned
`resultCodes`, `createStyxClientCodes` and `methods.*.codes` are only the exact unions
over the two supported versions, not permission to emit every union member from a 0.4.0 client.
`sdkInterfaceVersion` remains the historical constant, not an implicit creation version. A validator
must reject any versioned method/creation code outside that version's own set; an implementation
result outside its selected version's method/creation list fails conformance even if in the union.

<!-- styx-m3-sdk-interface-json:v1:start -->
```json
{
  "schema": "styx-m3-sdk-interface/v1",
  "closed": true,
  "sdkInterfaceVersion": "styx-m3-sdk/0.4.0-experimental",
  "sdkWireVersion": "styx-m3-sdk/0.3.0-experimental",
  "messageAdmission": {
    "requiresListenerBeforeOpen": true,
    "waiting": "bounded volatile ciphertext only",
    "wake": "onEvent registration",
    "lastUnsubscribe": "pause future opens; reserved in-flight delivery stays eligible",
    "receiptAfter": "actual invocation, not callback completion",
    "shutdown": "drop unopened ciphertext; settle reserved in-flight delivery under existing bounds",
    "appliesTo": "kind 4741 without ports.receiveState; with it see receiveState.emission"
  },
  "stability": "experimental-no-stability-promise",
  "publicModule": "styx-js/src/sdk/index.js",
  "implementationModule": "styx-js/src/sdk/client.js",
  "packageJsonChanged": false,
  "exports": [
    "SDK_INTERFACE_VERSION",
    "SDK_WIRE_VERSION",
    "SDK_SUPPORTED_INTERFACE_VERSIONS",
    "SdkResultCode",
    "DeliveryState",
    "RelayOutcome",
    "ClientState",
    "SdkEventKind",
    "isKnownResultCode",
    "createStyxClient"
  ],
  "config": {
    "required": [
      "interfaceVersion",
      "relays",
      "ports"
    ],
    "optional": [
      "clock",
      "random",
      "delivery",
      "publicRelayHosts",
      "receive",
      "transport"
    ],
    "relays": {
      "minItems": 1,
      "maxItems": 16,
      "distinct": true,
      "schemes": [
        "ws:",
        "wss:"
      ],
      "userinfo": false,
      "fragment": false,
      "defaultList": false,
      "hosts": "DIRECT loopback/allowlisted wss except remote onions; Tor remote v3 onion only (sections 4.1 and 4.6)"
    },
    "publicRelayHosts": {
      "type": "array",
      "minItems": 1,
      "maxItems": 16,
      "distinct": true,
      "absent": "DIRECT: no remote relay; Tor: required absence, remote onion endpoints governed only by section 4.6",
      "hostMinLength": 1,
      "hostMaxLength": 253,
      "minLabels": 2,
      "labelMinLength": 1,
      "labelMaxLength": 63,
      "characters": "lowercase ASCII a-z, 0-9, hyphen; single-dot separators",
      "labelEdgeHyphen": false,
      "leadingOrTrailingDot": false,
      "lastLabelReject": [
        "^[0-9]+$",
        "^0x[0-9a-f]*$"
      ],
      "normalise": false,
      "remoteUrl": {
        "scheme": "wss (case-insensitive)",
        "hostMatch": "ASCII-lowercased reg-name equals allowlist entry byte for byte",
        "userinfo": false,
        "explicitPort": false,
        "defaultPort": 443,
        "paths": [
          "",
          "/"
        ],
        "query": false,
        "fragment": false,
        "acceptedStringUnchanged": true
      }
    },
    "ports": [
      "storage",
      "session",
      "identity"
    ],
    "optionalPorts": [
      "receiveState"
    ],
    "delivery": {
      "fields": [
        "maxAttempts",
        "deadlineMs",
        "perRelayTimeoutMs",
        "receiptMode"
      ],
      "numericRule": "positive safe integer within selected C-DLV profile bounds; absent numeric fields take finite defaults in DIRECT only; all three mandatory in Tor; receiptMode default unchanged in both",
      "receiptMode": [
        "RECIPIENT_RECEIPT",
        "RELAY_ACCEPTANCE_ONLY"
      ]
    },
    "receive": {
      "requires": "ports.receiveState",
      "fields": [
        "maxPending",
        "maxUnacknowledged",
        "maxSeen",
        "maxStoredBytes"
      ],
      "numericRule": "positive safe integer at most max; absent means default",
      "limits": {
        "maxPending": {
          "default": 4096,
          "max": 65536
        },
        "maxUnacknowledged": {
          "default": 4096,
          "max": 65536
        },
        "maxSeen": {
          "default": 1048576,
          "max": 16777216
        },
        "maxStoredBytes": {
          "default": 268435456,
          "max": 4294967296
        }
      },
      "withoutReceiveState": "E_SDK_INVALID_CONFIG"
    },
    "unknownField": "E_SDK_INVALID_CONFIG",
    "transport": {
      "absent": "DIRECT historical profile with the host WebSocket and no factory",
      "profile": [
        "DIRECT",
        "TOR_SOCKS5_ONION"
      ],
      "profileViolationCode": "section 4.1 URL refusal classification table owns every class and precedence: unsupported version, malformed E_SDK_INVALID_CONFIG, then 0.5.0 E_SDK_PROFILE_VIOLATION for forbidden destinations or any present Tor publicRelayHosts key; every rejected 0.4.0 DIRECT URL remains E_SDK_INVALID_CONFIG",
      "socketFactory": {
        "member": "createSocket(url, context)",
        "required": "mandatory in TOR_SOCKS5_ONION, optional in DIRECT",
        "synchronousReturn": true,
        "requiredMembers": [
          "send",
          "close",
          "readyState",
          "onopen",
          "onmessage",
          "onclose",
          "onerror"
        ],
        "readyStateValues": {
          "CONNECTING": 0,
          "OPEN": 1,
          "CLOSING": 2,
          "CLOSED": 3
        },
        "refusal": "throw, promise/thenable, non-object, null or missing member -> internal TRANSPORT_EXHAUSTED immediately; public codes depend on section 5.5 aggregation/settlement",
        "noEventBeforeReturn": true,
        "context": [
          "isolationKey",
          "relayUrl",
          "purpose",
          "connectTimeoutMs",
          "signal"
        ],
        "purpose": [
          "DELIVERY",
          "INVITE"
        ],
        "releaseConfirmation": "onclose after resources are released",
        "cleanupLimit": "L, strictly below P = floor(perRelayTimeoutMs / 2)",
        "cleanupReserve": "R_clean, with L + R_clean <= P",
        "firstArgument": "TOR: canonical scheme/host/explicit-port serialisation; DIRECT: configured URL unchanged, including permitted path/query; always byte-identical to context.relayUrl",
        "earlyEvent": "a conformance obligation on the factory; the SDK installs its callbacks after the call and does not observe an earlier invocation",
        "ownership": "the SDK owns the socket from the factory return, including while CONNECTING, and requires close() to be honoured in every readyState",
        "cleanupTotalInterval": "L + R_clean, never above P",
        "missingConfirmation": "recorded in the delivery diagnostics of the attempt; never a public event, a persisted record or a result code",
        "contextRelayUrl": "the same profile-specific identity as the first argument",
        "signal": "AbortSignal from a per-socket global AbortController; additional to the SDK cancellation latch; missing globals fail client creation as E_SDK_INVALID_CONFIG; no new cancellation module",
        "cleanupOrder": "latch SDK cancellation, abort signal, close even CONNECTING, await release confirmation within L, force-close at expiry, reserve R_clean, dispose; applies to failed start, shutdown cleanup, retirement, replacement and orphans",
        "callbackInstallation": "owner cancellation/outcome registry prepared before factory invocation; actual socket callback slots installed only after return; registry survives detach/retirement",
        "closed": true,
        "fields": [
          "createSocket"
        ]
      },
      "torProfile": {
        "noDefault": true,
        "mandatoryExplicitTimings": [
          "connectTimeoutMs",
          "perRelayTimeoutMs",
          "maxAttempts",
          "deadlineMs"
        ],
        "publicRelayHosts": "must be absent, checked by key presence",
        "prerequisitesNotAttested": [
          "SOCKS port restricted to onion traffic",
          "no address mapping applicable to the configured onions, including wildcards",
          "control port disabled or authenticated, with declared operators and mapping permissions",
          "client-only instance without hidden-service directory, onion-routing or directory port"
        ],
        "isolationCredential": "base64url(HMAC-SHA-256(K, \"styx-tor-isolation/v1\" || 0x00 || identityTag || 0x00 || canonicalRelayUrl || 0x00 || purpose)), RFC 4648 without padding",
        "isolationKeySource": "32 bytes from SDK randomBytes/platform CSPRNG, never injectable backoff random or deliveryId; generated at Tor client creation after validation; any creation fault including entropy failure returns E_SDK_INVALID_CONFIG with no client",
        "upstreamBinding": "each socket/stream, pool and adapter connection is bound to its creating identity and effective credential; no reuse, multiplexing or sharing across distinct SDK identities; no credential replacement in place; reconnection preserves binding and retirement/replacement follows bounded cleanup without reuse or rebinding; no physical-circuit promise",
        "authenticationFormat": {
          "method": "RFC 1929 username/password 0x02 only",
          "greetingHex": "05 01 02",
          "acceptedSelectionHex": "05 02",
          "request": "01 09 3c 74 6f 72 53 30 58 3e 30 2b <password>",
          "username": "exactly 9 ASCII bytes <torS0X>0; explicit Tor extension format type 0; no RPC object ID or legacy-isolation retry",
          "password": "43 ASCII bytes of context.isolationKey, unchanged",
          "acceptedReplyHex": "01 00",
          "refusal": "no-auth 0x00, another method, 0xff, malformed selection/reply or failed authentication -> PROXY_REFUSED; no alternate-method retry",
          "instanceRequirement": "accept the selected credential-bearing form and enforce effective SOCKS-authentication isolation; acceptance alone proves no isolation or distinct physical circuits",
          "visibleTo": [
            "caller-supplied socket factory",
            "local SOCKS proxy",
            "potentially an external Tor controller"
          ],
          "forbiddenIn": [
            "relay WebSocket URL",
            "relay headers/subprotocols/frames",
            "SDK or bench logs",
            "diagnostics",
            "errors"
          ],
          "controllerLogs": "external recording is not attested by the SDK; bench must redact credentials"
        },
        "onionEndpoint": {
          "host": "56 characters from the RFC 4648 base32 alphabet [a-z2-7], then .onion",
          "decoding": "35 bytes in the order PUBKEY || CHECKSUM || VERSION: 32 key bytes, two checksum bytes, then the version byte",
          "versionByte": "the last decoded byte, 0x03",
          "checksum": "SHA3-256(\".onion checksum\" || PUBKEY || 0x03) first two bytes",
          "canonicalEncoding": "the 56 characters are the canonical lowercase encoding of those 35 bytes",
          "normalisation": "none",
          "port": "explicit 1-65535 without leading zeros, or the scheme default",
          "forbidden": [
            "clearnet host",
            "IP literal",
            "loopback",
            "path",
            "query",
            "fragment",
            "userinfo",
            "trailing slash"
          ],
          "directProfileRejection": {
            "rule": "a host whose ASCII-lowercased form ends in .onion is a remote onion endpoint and takes precedence over the allowlist rule",
            "styx-m3-sdk/0.4.0-experimental": "E_SDK_INVALID_CONFIG",
            "styx-m3-sdk/0.5.0-experimental": "E_SDK_PROFILE_VIOLATION",
            "timing": "before any socket, DNS resolution or relay attempt"
          },
          "endpointIdentity": "ASCII scheme, host and explicit port, serialised without a trailing slash; one value for the factory first argument, context.relayUrl, the isolation credential and the cursors",
          "wss": "full certificate and hostname verification; a failure is the typed TLS_FAILED cause; no downgrade to ws and no retry on another route"
        },
        "distribution": {
          "publicSubpath": "./tor",
          "export": "createTorSocketFactory({ proxyHost, proxyPort })",
          "peer": "peerDependencies.ws exactly 8.21.0, peerDependenciesMeta.ws.optional true; retain existing devDependencies.ws for WebSocket/WebSocketServer lane tests",
          "peerVersionRationale": "selected reproducible qualification target at the lower endpoint of the base manifest's existing ^8.21.0 dev dependency; avoids semver drift, not a claim of latest/audited/qualified dependency",
          "socketCallInputRefusal": "section 9.2: require canonical matching onion url/context and frozen exact context with 43 ASCII base64url isolationKey; structural synchronous fixed E_SDK_INVALID_CONFIG error before socket allocation, DNS/I/O or callback, including DIRECT input",
          "missingDependencyCode": "E_TOR_DEPENDENCY_MISSING",
          "coreEnginesNode": ">=18.0.0 unchanged",
          "torSubpathNode": ">=20.0.0",
          "browserBundle": "excluded; the isomorphic core imports no part of the adapter",
          "nodeFloorRationale": "selected adapter support/qualification policy; not implied by node:net or ws, whose pinned version declares Node >=10.0.0; core floor unchanged",
          "installationChecks": [
            "clean install from private local tarball with ws@8.21.0: ./sdk and ./tor resolve and construction returns the factory; preserve five original exports",
            "clean install without peer: ./sdk and ./tor imports resolve; factory construction throws E_TOR_DEPENDENCY_MISSING; no global WebSocket fallback",
            "no adapter browser bundle produced or exported"
          ],
          "missingDependencyTiming": "import succeeds without peer; factory construction throws typed E_TOR_DEPENDENCY_MISSING after input validation",
          "addedEntryPoints": {
            "./sdk": "./src/sdk/index.js",
            "./tor": "./src/transport/tor/index.js"
          },
          "preservedExports": {
            ".": "./src/index.js",
            "./crypto": "./src/crypto/index.js",
            "./ledger": "./src/ledger/index.js",
            "./transport": "./src/transport/index.js",
            "./storage": "./src/storage/index.js"
          }
        },
        "prohibitedFallbacks": [
          "environment proxy variables",
          "redirects",
          "discovery",
          "NIP-05",
          "electronic mail",
          "WebRTC",
          "STUN",
          "push"
        ],
        "directProfileIsolationKey": "the configured relay string, unchanged",
        "adapterInputs": {
          "proxyHost": "numeric literal 127.0.0.1 or ::1 only; typed synchronous constructor error E_SDK_INVALID_CONFIG before peer resolution, DNS or socket",
          "proxyPort": "required safe integer 1-65535; no default",
          "connect": "SOCKS5h CONNECT with ATYP=domain; the onion name is never resolved locally, not even from a cache",
          "construction": {
            "signature": "createTorSocketFactory({ proxyHost, proxyPort })",
            "success": "synchronous closed { createSocket }",
            "failure": "synchronously thrown Error with own read-only code; not an SDK result envelope",
            "codes": [
              "E_SDK_INVALID_CONFIG",
              "E_TOR_DEPENDENCY_MISSING"
            ],
            "precedence": "validate closed plain object and exact own data fields first; invalid inputs E_SDK_INVALID_CONFIG before loading the peer",
            "importWithoutPeer": "./tor imports without loading/resolving ws on a supported Node runtime",
            "peerTiming": "after valid inputs, node:module createRequire loads ws and ws/package.json; missing/unusable/non-8.21.0 peer throws E_TOR_DEPENDENCY_MISSING at this constructor call",
            "otherInternalFault": "E_SDK_INVALID_CONFIG",
            "effects": "zero lookup/socket/network calls on constructor success or failure",
            "errorText": "fixed, no input, credential, host, path or copied upstream diagnostics",
            "fallback": false
          }
        },
        "hostWebSocketGlobal": "a factory client needs no host WebSocket global",
        "containedStart": "0.5.0 TOR_SOCKS5_ONION only: E_SDK_SESSION_FAILED after client-state checks, before set/catch-up and before recording start success; recheck after untrusted recovery; phase duration unchanged; zero factory/socket/REQ for already-contained input, archive readable",
        "transportProperties": "future requirements only; not a security claim or runtime evidence; no fallback when the factory is absent, refuses or fails"
      },
      "admittedByVersions": [
        "styx-m3-sdk/0.5.0-experimental"
      ],
      "seams": {
        "socketTransport": "creates sockets; public factory seam passed to real RelayPool construction; does not invoke transport.create",
        "transport.create": "fake pool override for in-process tests only; unreachable from public wiring; mutually exclusive with socketTransport, both supplied is invalid"
      },
      "conditionCodeSurface": {
        "owner": "section 5.5",
        "initialAllTransportZeroConnected": "E_SDK_TRANSPORT_UNAVAILABLE in 0.5.0 factory start/invitation results; independent of operational counters",
        "initialMixedUnknownOrConnectingZeroConnected": "E_SDK_NO_RELAY_AVAILABLE",
        "initialSomeConnected": "internal { connectedRelays }; public { ok: true, value: { clientState: RUNNING, connectedRelays } }",
        "singleEndpointFailure": "internal callback only; structural refusal or third operational failure -> TRANSPORT_EXHAUSTED",
        "deliverySettlement": "C-DLV 4.7 necessary and sufficient guarded condition -> FAILED_NOT_ACCEPTED / lastCode E_SDK_TRANSPORT_UNAVAILABLE",
        "send": "QUEUED before network result; no E_SDK_TRANSPORT_UNAVAILABLE method result",
        "profileViolation": "configuration only; never lastCode",
        "adapterErrors": "section 9.2 typed synchronous Error, separate from SDK result codes"
      },
      "fields": [
        "profile",
        "socketFactory",
        "connectTimeoutMs"
      ],
      "requiredFieldsWhenPresent": [
        "profile"
      ],
      "connectTimeoutMsRule": "C-DLV section 3 profile bounds; absent default only in DIRECT, explicit mandatory in Tor; supplied DIRECT value controls real-pool timer with or without factory; no-factory formulas retain conservative 10000 upper allowance"
    }
  },
  "clientStates": [
    "CREATED",
    "RUNNING",
    "STOPPED"
  ],
  "methods": {
    "start": {
      "allowedIn": [
        "CREATED"
      ],
      "codes": [
        "E_SDK_SESSION_FAILED",
        "E_SDK_ALREADY_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_STORAGE_NOT_EMPTY",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_IDENTITY_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_RECEIVE_STATE_INCOMPATIBLE",
        "E_SDK_TRANSPORT_UNAVAILABLE"
      ]
    },
    "send": {
      "allowedIn": [
        "RUNNING"
      ],
      "codes": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_PAYLOAD_TOO_LARGE",
        "E_SDK_QUEUE_FULL",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_SESSION_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_RECEIVE_STATE_FAILED"
      ]
    },
    "getDelivery": {
      "allowedIn": [
        "RUNNING",
        "STOPPED"
      ],
      "codes": [
        "E_SDK_NOT_STARTED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_UNKNOWN_DELIVERY",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ]
    },
    "cancel": {
      "allowedIn": [
        "RUNNING"
      ],
      "codes": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_UNKNOWN_DELIVERY",
        "E_SDK_DELIVERY_TERMINAL",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ]
    },
    "onEvent": {
      "allowedIn": [
        "CREATED",
        "RUNNING",
        "STOPPED"
      ],
      "codes": [
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ]
    },
    "shutdown": {
      "allowedIn": [
        "CREATED",
        "RUNNING"
      ],
      "codes": [
        "E_SDK_CLIENT_STOPPED"
      ]
    },
    "publishKeyPackage": {
      "allowedIn": [
        "RUNNING"
      ],
      "codes": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_SESSION_FAILED",
        "E_SDK_IDENTITY_FAILED",
        "E_SDK_PUBLISH_NOT_ACCEPTED",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_TRANSPORT_UNAVAILABLE"
      ]
    },
    "invite": {
      "allowedIn": [
        "RUNNING"
      ],
      "codes": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_KEYPACKAGE_NOT_FOUND",
        "E_SDK_SESSION_FAILED",
        "E_SDK_IDENTITY_FAILED",
        "E_SDK_PUBLISH_NOT_ACCEPTED",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_TRANSPORT_UNAVAILABLE"
      ]
    },
    "acceptInvite": {
      "allowedIn": [
        "RUNNING"
      ],
      "codes": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_SESSION_FAILED",
        "E_SDK_INVITE_TIMEOUT",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_TRANSPORT_UNAVAILABLE"
      ]
    },
    "acknowledgeMessage": {
      "allowedIn": [
        "RUNNING"
      ],
      "alsoAllowedDuringStartAfterLoad": true,
      "codes": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_UNKNOWN_MESSAGE",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ]
    }
  },
  "createStyxClientCodes": [
    "E_SDK_UNSUPPORTED_VERSION",
    "E_SDK_INVALID_CONFIG",
    "E_SDK_PROFILE_VIOLATION"
  ],
  "resultEnvelope": {
    "success": [
      "ok",
      "value"
    ],
    "failure": [
      "ok",
      "code"
    ],
    "neverRejects": true,
    "neverThrows": true
  },
  "resultCodes": [
    "E_SDK_UNSUPPORTED_VERSION",
    "E_SDK_INVALID_CONFIG",
    "E_SDK_INVALID_ARGUMENT",
    "E_SDK_PAYLOAD_TOO_LARGE",
    "E_SDK_NOT_STARTED",
    "E_SDK_ALREADY_STARTED",
    "E_SDK_CLIENT_STOPPED",
    "E_SDK_STORAGE_NOT_EMPTY",
    "E_SDK_NO_RELAY_AVAILABLE",
    "E_SDK_QUEUE_FULL",
    "E_SDK_UNKNOWN_DELIVERY",
    "E_SDK_DELIVERY_TERMINAL",
    "E_SDK_STORAGE_FAILED",
    "E_SDK_SESSION_FAILED",
    "E_SDK_IDENTITY_FAILED",
    "E_SDK_INBOUND_INVALID",
    "E_SDK_INTERNAL",
    "E_SDK_UNKNOWN_CODE",
    "E_SDK_NOT_CONFIGURED",
    "E_SDK_PUBLISH_NOT_ACCEPTED",
    "E_SDK_KEYPACKAGE_NOT_FOUND",
    "E_SDK_INVITE_TIMEOUT",
    "E_SDK_RECEIVE_STATE_FAILED",
    "E_SDK_RECEIVE_STATE_INCOMPATIBLE",
    "E_SDK_RECEIVE_STATE_CONFLICT",
    "E_SDK_RECEIVE_STATE_CAPACITY",
    "E_SDK_UNKNOWN_MESSAGE",
    "E_SDK_PROFILE_VIOLATION",
    "E_SDK_TRANSPORT_UNAVAILABLE"
  ],
  "inboundDiscardCodes": [
    "E_SDK_INBOUND_INVALID",
    "E_SDK_SESSION_FAILED",
    "E_SDK_UNKNOWN_CODE"
  ],
  "unknownValuePolicy": {
    "methodResult": "E_SDK_UNKNOWN_CODE",
    "appliesTo": "nonTerminalOutboundItems",
    "terminalItemsUnchanged": true,
    "outboundItemBeforeAcceptance": "FAILED_NOT_ACCEPTED",
    "outboundItemAfterAcceptance": "FAILED_NO_RECEIPT",
    "afterAcceptanceMode": "RECIPIENT_RECEIPT",
    "consumer": "treat as failure; never infer success, acceptance or receipt",
    "creationFault": "E_SDK_INVALID_CONFIG including entropy/internal faults, never E_SDK_INTERNAL at creation",
    "versionedLookup": "section 5.3 slot/operation table: 0.4.0 outbox/legacy inbound code slots use historical 22-code set and storage.list lastCode accepts null or that set before shape/emptiness; other 0.4.0 code lookups use 27; 0.5.0 code slots use client 29-code set and stored lastCode also permits null; port-response lastCode inspected by outbox/legacy inbound and lane-emitted decision/snapshot lastCode use only C-DLV.lastCodesByVersion including null, with port-response unknown-slot precedence before return-shape validation; client-wrapper closed-slot/readSnapshot lastCode validation instead accepts null or the client's 27/29-code set without enlarging lane emissions; never use one-argument predicate default for 0.5.0"
  },
  "deliveryStates": {
    "QUEUED": {
      "terminal": false
    },
    "IN_FLIGHT": {
      "terminal": false
    },
    "RELAY_ACCEPTED_AWAITING_RECEIPT": {
      "terminal": false
    },
    "RELAY_ACCEPTED": {
      "terminal": true,
      "success": true,
      "mode": "RELAY_ACCEPTANCE_ONLY"
    },
    "RECIPIENT_RECEIPT_RECEIVED": {
      "terminal": true,
      "success": true,
      "mode": "RECIPIENT_RECEIPT"
    },
    "FAILED_NOT_ACCEPTED": {
      "terminal": true,
      "success": false
    },
    "FAILED_NO_RECEIPT": {
      "terminal": true,
      "success": false,
      "mode": "RECIPIENT_RECEIPT"
    },
    "CANCELLED": {
      "terminal": true,
      "success": false
    },
    "LOST_ON_SHUTDOWN": {
      "terminal": true,
      "success": false
    }
  },
  "transitions": {
    "QUEUED": [
      "IN_FLIGHT",
      "CANCELLED",
      "FAILED_NOT_ACCEPTED",
      "LOST_ON_SHUTDOWN"
    ],
    "IN_FLIGHT": [
      "QUEUED",
      "RELAY_ACCEPTED_AWAITING_RECEIPT",
      "RELAY_ACCEPTED",
      "FAILED_NOT_ACCEPTED",
      "CANCELLED",
      "LOST_ON_SHUTDOWN"
    ],
    "RELAY_ACCEPTED_AWAITING_RECEIPT": [
      "RECIPIENT_RECEIPT_RECEIVED",
      "FAILED_NO_RECEIPT",
      "CANCELLED",
      "LOST_ON_SHUTDOWN"
    ],
    "RELAY_ACCEPTED": [],
    "RECIPIENT_RECEIPT_RECEIVED": [],
    "FAILED_NOT_ACCEPTED": [],
    "FAILED_NO_RECEIPT": [],
    "CANCELLED": [],
    "LOST_ON_SHUTDOWN": []
  },
  "snapshotFields": [
    "deliveryId",
    "recipient",
    "state",
    "terminal",
    "attempts",
    "createdAt",
    "deadlineAt",
    "lastCode",
    "relayOutcomes"
  ],
  "relayOutcomes": [
    "PENDING",
    "ACCEPTED",
    "REJECTED",
    "TIMED_OUT",
    "UNREACHABLE"
  ],
  "events": {
    "CLIENT_STATE_CHANGED": [
      "clientState"
    ],
    "DELIVERY_STATE_CHANGED": [
      "deliveryId",
      "state",
      "terminal",
      "lastCode"
    ],
    "MESSAGE_RECEIVED": [
      "sender",
      "payload",
      "eventId"
    ],
    "INBOUND_DISCARDED": [
      "code"
    ],
    "RECEIVE_STATE_CAPACITY": [
      "scope"
    ],
    "RECEIVE_STATE_FAILED": [
      "code"
    ],
    "RECEIVE_STATE_CLOCK_SKEW": [
      "scope",
      "relay"
    ]
  },
  "ports": {
    "storage": [
      "put",
      "get",
      "update",
      "remove",
      "list"
    ],
    "session": [
      "seal",
      "open"
    ],
    "identity": [
      "getPublicKey",
      "sign"
    ],
    "clock": [
      "now",
      "setTimer",
      "clearTimer"
    ],
    "random": [
      "nextUint32"
    ],
    "receiveState": [
      "load",
      "stage",
      "commit",
      "ack",
      "receiptDone",
      "commitCursor",
      "resolve"
    ]
  },
  "portFailureCodes": {
    "storage": "E_SDK_STORAGE_FAILED",
    "session": "E_SDK_SESSION_FAILED",
    "identity": "E_SDK_IDENTITY_FAILED",
    "receiveState": "E_SDK_RECEIVE_STATE_FAILED",
    "clock": "E_SDK_INTERNAL",
    "random": "E_SDK_INTERNAL"
  },
  "secretKeyMaterialCrossesInterface": false,
  "outerBounds": {
    "finiteAttemptsAndDeadline": true,
    "exactlyOnce": false,
    "ordering": false,
    "crossRestart": false,
    "relayAcceptanceDistinctFromReceipt": true,
    "receiptProvesReading": false,
    "processLifetimeOnly": true,
    "orderlyShutdownReportsLost": true,
    "crashReportsNothing": true,
    "normativeWireFormat": false,
    "relayUrlsInjectedOnly": true
  },
  "imports": {
    "lane": "styx-js/src/sdk/** modules present at the importing card base or in its own allowlist",
    "utils": {
      "path": "styx-js/src/utils.js",
      "names": [
        "EventEmitter",
        "uuidv4",
        "bytesToHex",
        "hexToBytes",
        "utf8Encode",
        "utf8Decode",
        "randomBytes",
        "constantTimeEqual",
        "concatBytes",
        "bytesToBase64",
        "base64ToBytes",
        "secureZero"
      ]
    },
    "transport": {
      "styx-js/src/transport/transport-interface.js": [
        "TransportInterface",
        "TransportState",
        "TransportMessage"
      ],
      "styx-js/src/transport/nostr-transport.js": [
        "RelayPool"
      ]
    },
    "packages": {
      "@noble/hashes/sha256": {
        "names": [
          "sha256"
        ],
        "allowedIn": [
          "src",
          "test"
        ]
      },
      "@noble/curves/secp256k1": {
        "names": [
          "schnorr"
        ],
        "allowedIn": [
          "src",
          "test"
        ],
        "srcUse": "verify only"
      },
      "@jest/globals": {
        "names": [
          "describe",
          "test",
          "it",
          "expect",
          "beforeAll",
          "beforeEach",
          "afterAll",
          "afterEach",
          "jest"
        ],
        "allowedIn": [
          "test"
        ]
      },
      "ws": {
        "names": [
          "WebSocket",
          "WebSocketServer"
        ],
        "allowedIn": [
          "test"
        ]
      },
      "@noble/hashes/hmac": {
        "names": [
          "hmac"
        ],
        "allowedIn": [
          "src"
        ],
        "use": "isolation credential of the Tor profile"
      },
      "@noble/hashes/sha3": {
        "names": [
          "sha3_256"
        ],
        "allowedIn": [
          "src",
          "test"
        ],
        "use": "onion v3 checksum"
      }
    },
    "nodeBuiltinsTestOnly": [
      "node:assert",
      "node:events",
      "node:net",
      "node:http",
      "node:timers",
      "node:timers/promises",
      "node:crypto"
    ],
    "noImport": [
      "styx-js/src/storage/**",
      "styx-js/src/crypto/**",
      "styx-js/src/config/**",
      "styx-js/apps/**"
    ],
    "forbiddenTransportExports": [
      "OutboxWorker",
      "TransportFailover",
      "WebRTCTransport",
      "BroadcastChannelTransport",
      "NostrChatTransport"
    ],
    "newDependency": false,
    "referenceReceiveException": {
      "trees": [
        "styx-js/reference/receive-state/**",
        "styx-js/test/sdk-receive/**"
      ],
      "importedByLane": false,
      "crypto": {
        "styx-js/src/crypto/mls/mls-engine.js": [
          "MlsEngine",
          "MlsBindingError"
        ],
        "styx-js/src/crypto/mls/mls-session.js": [
          "isMlsApplicationMessage"
        ]
      },
      "vendor": {
        "styx-js/vendor/openmls-wasm/openmls_wasm.js": [
          "Group"
        ],
        "groupUse": "read-only Group.load, export_key and free of a handle the adapter loaded itself",
        "wasmBytes": "styx-js/vendor/openmls-wasm/openmls_wasm_bg.wasm read as a file"
      },
      "nodeBuiltins": [
        "node:crypto",
        "node:fs",
        "node:fs/promises",
        "node:path",
        "node:os"
      ],
      "nodeBuiltinsCrashTestOnly": [
        "node:child_process"
      ],
      "globals": [
        "Buffer"
      ],
      "testsAlso": [
        "SDK entry point",
        "allowed utils",
        "schnorr",
        "sha256",
        "WebSocket",
        "WebSocketServer",
        "@jest/globals names"
      ],
      "authority": "M3-RECEIVE-2, contract #570, scope extension #400/6723784844"
    },
    "torAdapter": {
      "path": "styx-js/src/transport/tor/**",
      "publicSubpath": "./tor",
      "export": "createTorSocketFactory",
      "allowedIn": [
        "the subpath's own files",
        "test"
      ],
      "nodeBuiltins": [
        "node:net",
        "node:tls",
        "node:crypto",
        "node:buffer",
        "node:stream",
        "node:module"
      ],
      "peer": "ws",
      "importedByCore": false,
      "peerVersionData": "ws/package.json, adapter index.js only",
      "plannedModules": [
        "styx-js/src/transport/tor/index.js"
      ]
    },
    "reachableClosure": {
      "owner": "section 9.1",
      "root": "styx-js/src/sdk/index.js",
      "baseSha": "07fe3d3c9fd79ee48140eb3689fd5e4b8df5518f",
      "repositoryFiles": [
        "styx-js/src/crypto/mls/archive-only.js",
        "styx-js/src/sdk/client.js",
        "styx-js/src/sdk/delivery/catch-up.js",
        "styx-js/src/sdk/delivery/outbox.js",
        "styx-js/src/sdk/delivery/receipts.js",
        "styx-js/src/sdk/delivery/receive-state.js",
        "styx-js/src/sdk/delivery/relay-pool.js",
        "styx-js/src/sdk/delivery/retry.js",
        "styx-js/src/sdk/index.js",
        "styx-js/src/sdk/invite.js",
        "styx-js/src/sdk/relay-url.js",
        "styx-js/src/sdk/wire-version.js",
        "styx-js/src/transport/nostr-transport.js",
        "styx-js/src/transport/transport-interface.js",
        "styx-js/src/utils.js"
      ],
      "basePackageSpecifiers": [
        "@noble/curves/secp256k1",
        "@noble/hashes/sha256"
      ],
      "completedPackageSpecifiers": [
        "@noble/curves/secp256k1",
        "@noble/hashes/sha256",
        "@noble/hashes/hmac",
        "@noble/hashes/sha3"
      ],
      "plannedNewCoreModules": [],
      "cancellation": "global AbortController/AbortSignal; no import",
      "comparison": "exact equality, extra/missing/unresolved edge fails; no Tor subtree",
      "newEdgeAuthority": "prospective exact contract amendment",
      "runtimeTraps": [
        "WebSocket",
        "fetch",
        "RTCPeerConnection",
        "node:dns"
      ],
      "excludedExports": [
        "StyxChat",
        "SovereignLedger",
        "PushRegistrar",
        "WebRTCTransport",
        "NostrTransport",
        "RelayPool (raw public entry)",
        "TransportFailover",
        "OutboxWorker",
        "NostrChatTransport",
        "BroadcastChannelTransport"
      ],
      "otherExcludedSurfaces": "all other root/facade/chat exports, arbitrary caller ports, reference adapter, raw imports, WASM and loaders"
    }
  },
  "network": {
    "laneTestRelays": "loopback only, started inside the test",
    "relayUrlLiteralInSrcSdk": false
  },
  "ownedByCDlv": [
    "queue transitions timing",
    "retransmission and backoff bounds",
    "maxAttempts, deadlineMs, perRelayTimeoutMs bounds and defaults",
    "payload maximum",
    "queue bound",
    "port call timeout value (finite, at most perRelayTimeoutMs, enforced by the host timer)",
    "receipt structure and validation",
    "duplicate handling",
    "per-relay outcome rules",
    "SDK-internal record and on-wire structures, including message identifiers, receipts, acknowledgements, Nostr event kinds and tags",
    "terminal processing slack",
    "durable receive flow, retry budget and passes, per-pool subscription ids, cursor barrier and clock-skew rule (C-DLV 5.4, 7.4)",
    "profile timing ranges, Tor deadline margin, every-factory cleanup limit/reserve and lifecycle-bound formulas (C-DLV section 3)"
  ],
  "cDlvMayNotChange": [
    "exports",
    "config fields",
    "methods",
    "result codes",
    "delivery states",
    "transitions",
    "relay outcomes",
    "public SDK event kinds and fields (section 7)",
    "port methods",
    "outer bounds",
    "imports"
  ],
  "optionalInvitationPorts": {
    "allOrNone": true,
    "session": [
      "createKeyPackage",
      "startSession",
      "joinSession"
    ],
    "identity": [
      "giftWrap",
      "unwrapGift"
    ],
    "absent": "E_SDK_NOT_CONFIGURED",
    "partial": "E_SDK_INVALID_CONFIG",
    "callerSemantics": "section 8.2 and 8.3; SDK implements no MLS or gift-wrap cryptography",
    "sourceTestException": "styx-js/test/sdk-mls/invite-mls.test.js only, owner #317/6316724633"
  },
  "invitation": {
    "argumentsClosed": true,
    "acceptedRelays": "frozen ascending accepting config.relays indices",
    "relaySets": "independent and disposed before resolution",
    "newCodesInbound": false,
    "failedCandidateEmits": false,
    "shutdown": "section 4.2, disposal in step 4 after LOST_ON_SHUTDOWN",
    "retry": "fresh engines, ports and clients on both sides after session failure",
    "hostBounds": "C-DLV section 3 lifecycle-bound table; factory profiles include configured C plus full cleanup Q, historical +10000 formulas without factory only",
    "lateAcceptance": "connectTimeoutMs < P: eligible acceptance remains success through bounded cleanup"
  },
  "receiveState": {
    "optional": true,
    "allOrNone": true,
    "methods": [
      "load",
      "stage",
      "commit",
      "ack",
      "receiptDone",
      "commitCursor",
      "resolve"
    ],
    "requiredSessionMethods": [
      "openCandidate",
      "isKnownSender"
    ],
    "partialOrMissingSessionMethod": "E_SDK_INVALID_CONFIG",
    "absent": "0.3.1 behaviour plus eventId, acknowledgeMessage E_SDK_NOT_CONFIGURED and the enlarged closed sets; H17 stays declared",
    "conditionalDurableReceiveException": {
      "requires": "ports.receiveState and the caller semantics of sections 8.2 and 8.5",
      "kinds": [
        4741
      ],
      "stagedEventRecoverableAcrossRestartAndCrash": true,
      "committedIdOpenedAgain": false,
      "redeliveredUntilAcknowledged": true,
      "beforeStage": "relay-dependent",
      "outboundResume": false,
      "completeness": false,
      "globalOrdering": false,
      "exactlyOnceApplicationEffect": false,
      "verifiedBySdk": false
    },
    "scope": "styx-m3-delivery/4741/wire-0.3.0",
    "schema": "styx-m3-receive-state/v1",
    "operationId": "32 lowercase hex from randomBytes(16), fresh per write, never reused within the client; none for resolve",
    "writesSerialized": true,
    "portCallTimeout": "each call",
    "snapshotFields": [
      "schema",
      "identity",
      "scope",
      "revision",
      "storedBytes",
      "cursors",
      "pending",
      "ready",
      "acknowledged",
      "receiptsDue",
      "seen"
    ],
    "records": {
      "pending": [
        "eventId",
        "sender",
        "ciphertext",
        "receiptRequested"
      ],
      "ready": [
        "eventId",
        "sender",
        "payload",
        "receiptDue"
      ],
      "receiptsDue": [
        "eventId",
        "sender"
      ],
      "cursors": [
        "relay",
        "syncedUntil"
      ],
      "seen": "event ids of every durable kind-4741 entry in any state",
      "acknowledged": "event ids of acknowledged application results only"
    },
    "disjointSubsetsOfSeen": [
      "pending",
      "ready",
      "acknowledged"
    ],
    "commitResults": {
      "application": [
        "type",
        "sender",
        "payload",
        "receiptDue"
      ],
      "rejected": [
        "type"
      ]
    },
    "writeSuccess": [
      "revision",
      "storedBytes"
    ],
    "resolveResults": {
      "committed": [
        "status",
        "revision",
        "storedBytes",
        "result"
      ],
      "aborted": [
        "status",
        "revision"
      ],
      "abortedOptional": [
        "storedBytes"
      ]
    },
    "portCodes": {
      "load": [
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_RECEIVE_STATE_INCOMPATIBLE"
      ],
      "stage": [
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_RECEIVE_STATE_CONFLICT"
      ],
      "commit": [
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_RECEIVE_STATE_CONFLICT",
        "E_SDK_RECEIVE_STATE_CAPACITY"
      ],
      "ack": [
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_RECEIVE_STATE_CONFLICT"
      ],
      "receiptDone": [
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_RECEIVE_STATE_CONFLICT"
      ],
      "commitCursor": [
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_RECEIVE_STATE_CONFLICT"
      ],
      "resolve": [
        "E_SDK_RECEIVE_STATE_FAILED"
      ]
    },
    "uncertainWrite": "throw, rejection, timeout, malformed value or code outside the method set",
    "openCandidate": {
      "fields": [
        "receiveOutcome",
        "ticket",
        "plaintext"
      ],
      "receiveOutcome": [
        "application",
        "retry",
        "reject"
      ],
      "plaintextExactlyFor": "application",
      "ticket": "present, opaque, passed unchanged to commit",
      "failure": "entry stays PENDING, as retry"
    },
    "isKnownSender": {
      "returns": "boolean",
      "false": "not admitted; not staged, opened, emitted, receipted or remembered",
      "failure": "not staged; barrier failure"
    },
    "quotas": {
      "counts": "entries returned by load plus later writes",
      "reached": "new admission stops; crossing write completes; nothing deleted",
      "event": "RECEIVE_STATE_CAPACITY once per crossing",
      "commitCapacityRefusal": "entry stays PENDING; admission stops until the next successful commit or ack",
      "maxSeenSaturationPersistent": true
    },
    "failStop": {
      "frozenBy": "any definite refusal or uncertain result of stage, ack, receiptDone or commitCursor; commit refused with E_SDK_RECEIVE_STATE_FAILED or E_SDK_RECEIVE_STATE_CONFLICT",
      "frozenUntil": "shutdown and a new client whose start completes a successful load",
      "pausedBy": "uncertain commit",
      "pausedUntil": "resolve committed or aborted; failed resolve keeps paused",
      "blocked": [
        "admission",
        "open",
        "cursor commit",
        "receipt publication",
        "acknowledgeMessage",
        "send",
        "publishKeyPackage",
        "invite",
        "acceptInvite"
      ],
      "methodCode": "E_SDK_RECEIVE_STATE_FAILED",
      "event": "RECEIVE_STATE_FAILED once per entry into the condition",
      "fallbackToPathWithoutPort": false
    },
    "acknowledgeMessage": {
      "success": [
        "eventId"
      ],
      "readyRequiresInvocationInCurrentRun": true,
      "alreadyAcknowledged": "success without a write",
      "unknownNotInvokedOrRejected": "E_SDK_UNKNOWN_MESSAGE",
      "hostBound": "5 * port-call timeout"
    },
    "emission": {
      "only": "committed application results (READY)",
      "waitsForListenerBeforeOpen": false,
      "order": "commit order, loaded entries first",
      "wake": [
        "load in start",
        "commit",
        "onEvent registration",
        "redelivery pass"
      ],
      "redeliveryIntervalMs": 60000,
      "oneDispatchPerEntry": true,
      "acknowledgedBeforeDispatchInvokesNothing": true,
      "invocationIsAcknowledgement": false
    },
    "receipts": "obligation committed with the application result; published after a reserved listener invocation or acknowledgement, at most once per run, receiptDone after first OK true; never reopened",
    "inboundDiscardedCodes": [
      "E_SDK_INBOUND_INVALID",
      "E_SDK_SESSION_FAILED",
      "E_SDK_UNKNOWN_CODE"
    ],
    "atRest": "caller encrypts ciphertext, plaintext until ack, MLS state, peer bindings and metadata; physical erasure not claimed",
    "callerSemantics": "section 8.2 coordinator and section 8.5; not checked by the SDK"
  },
  "sdkSupportedInterfaceVersions": [
    "styx-m3-sdk/0.4.0-experimental",
    "styx-m3-sdk/0.5.0-experimental"
  ],
  "resultCodesByVersion": {
    "styx-m3-sdk/0.4.0-experimental": [
      "E_SDK_UNSUPPORTED_VERSION",
      "E_SDK_INVALID_CONFIG",
      "E_SDK_INVALID_ARGUMENT",
      "E_SDK_PAYLOAD_TOO_LARGE",
      "E_SDK_NOT_STARTED",
      "E_SDK_ALREADY_STARTED",
      "E_SDK_CLIENT_STOPPED",
      "E_SDK_STORAGE_NOT_EMPTY",
      "E_SDK_NO_RELAY_AVAILABLE",
      "E_SDK_QUEUE_FULL",
      "E_SDK_UNKNOWN_DELIVERY",
      "E_SDK_DELIVERY_TERMINAL",
      "E_SDK_STORAGE_FAILED",
      "E_SDK_SESSION_FAILED",
      "E_SDK_IDENTITY_FAILED",
      "E_SDK_INBOUND_INVALID",
      "E_SDK_INTERNAL",
      "E_SDK_UNKNOWN_CODE",
      "E_SDK_NOT_CONFIGURED",
      "E_SDK_PUBLISH_NOT_ACCEPTED",
      "E_SDK_KEYPACKAGE_NOT_FOUND",
      "E_SDK_INVITE_TIMEOUT",
      "E_SDK_RECEIVE_STATE_FAILED",
      "E_SDK_RECEIVE_STATE_INCOMPATIBLE",
      "E_SDK_RECEIVE_STATE_CONFLICT",
      "E_SDK_RECEIVE_STATE_CAPACITY",
      "E_SDK_UNKNOWN_MESSAGE"
    ],
    "styx-m3-sdk/0.5.0-experimental": [
      "E_SDK_UNSUPPORTED_VERSION",
      "E_SDK_INVALID_CONFIG",
      "E_SDK_INVALID_ARGUMENT",
      "E_SDK_PAYLOAD_TOO_LARGE",
      "E_SDK_NOT_STARTED",
      "E_SDK_ALREADY_STARTED",
      "E_SDK_CLIENT_STOPPED",
      "E_SDK_STORAGE_NOT_EMPTY",
      "E_SDK_NO_RELAY_AVAILABLE",
      "E_SDK_QUEUE_FULL",
      "E_SDK_UNKNOWN_DELIVERY",
      "E_SDK_DELIVERY_TERMINAL",
      "E_SDK_STORAGE_FAILED",
      "E_SDK_SESSION_FAILED",
      "E_SDK_IDENTITY_FAILED",
      "E_SDK_INBOUND_INVALID",
      "E_SDK_INTERNAL",
      "E_SDK_UNKNOWN_CODE",
      "E_SDK_NOT_CONFIGURED",
      "E_SDK_PUBLISH_NOT_ACCEPTED",
      "E_SDK_KEYPACKAGE_NOT_FOUND",
      "E_SDK_INVITE_TIMEOUT",
      "E_SDK_RECEIVE_STATE_FAILED",
      "E_SDK_RECEIVE_STATE_INCOMPATIBLE",
      "E_SDK_RECEIVE_STATE_CONFLICT",
      "E_SDK_RECEIVE_STATE_CAPACITY",
      "E_SDK_UNKNOWN_MESSAGE",
      "E_SDK_PROFILE_VIOLATION",
      "E_SDK_TRANSPORT_UNAVAILABLE"
    ]
  },
  "createStyxClientCodesByVersion": {
    "styx-m3-sdk/0.4.0-experimental": [
      "E_SDK_UNSUPPORTED_VERSION",
      "E_SDK_INVALID_CONFIG"
    ],
    "styx-m3-sdk/0.5.0-experimental": [
      "E_SDK_UNSUPPORTED_VERSION",
      "E_SDK_INVALID_CONFIG",
      "E_SDK_PROFILE_VIOLATION"
    ]
  },
  "methodsByVersion": {
    "styx-m3-sdk/0.4.0-experimental": {
      "start": [
        "E_SDK_ALREADY_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_STORAGE_NOT_EMPTY",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_IDENTITY_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_RECEIVE_STATE_INCOMPATIBLE"
      ],
      "send": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_PAYLOAD_TOO_LARGE",
        "E_SDK_QUEUE_FULL",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_SESSION_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_RECEIVE_STATE_FAILED"
      ],
      "getDelivery": [
        "E_SDK_NOT_STARTED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_UNKNOWN_DELIVERY",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ],
      "cancel": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_UNKNOWN_DELIVERY",
        "E_SDK_DELIVERY_TERMINAL",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ],
      "onEvent": [
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ],
      "shutdown": [
        "E_SDK_CLIENT_STOPPED"
      ],
      "publishKeyPackage": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_SESSION_FAILED",
        "E_SDK_IDENTITY_FAILED",
        "E_SDK_PUBLISH_NOT_ACCEPTED",
        "E_SDK_RECEIVE_STATE_FAILED"
      ],
      "invite": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_KEYPACKAGE_NOT_FOUND",
        "E_SDK_SESSION_FAILED",
        "E_SDK_IDENTITY_FAILED",
        "E_SDK_PUBLISH_NOT_ACCEPTED",
        "E_SDK_RECEIVE_STATE_FAILED"
      ],
      "acceptInvite": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_SESSION_FAILED",
        "E_SDK_INVITE_TIMEOUT",
        "E_SDK_RECEIVE_STATE_FAILED"
      ],
      "acknowledgeMessage": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_UNKNOWN_MESSAGE",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ]
    },
    "styx-m3-sdk/0.5.0-experimental": {
      "start": [
        "E_SDK_SESSION_FAILED",
        "E_SDK_ALREADY_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_STORAGE_NOT_EMPTY",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_IDENTITY_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_RECEIVE_STATE_INCOMPATIBLE",
        "E_SDK_TRANSPORT_UNAVAILABLE"
      ],
      "send": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_PAYLOAD_TOO_LARGE",
        "E_SDK_QUEUE_FULL",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_SESSION_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_RECEIVE_STATE_FAILED"
      ],
      "getDelivery": [
        "E_SDK_NOT_STARTED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_UNKNOWN_DELIVERY",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ],
      "cancel": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_UNKNOWN_DELIVERY",
        "E_SDK_DELIVERY_TERMINAL",
        "E_SDK_STORAGE_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ],
      "onEvent": [
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ],
      "shutdown": [
        "E_SDK_CLIENT_STOPPED"
      ],
      "publishKeyPackage": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_SESSION_FAILED",
        "E_SDK_IDENTITY_FAILED",
        "E_SDK_PUBLISH_NOT_ACCEPTED",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_TRANSPORT_UNAVAILABLE"
      ],
      "invite": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_KEYPACKAGE_NOT_FOUND",
        "E_SDK_SESSION_FAILED",
        "E_SDK_IDENTITY_FAILED",
        "E_SDK_PUBLISH_NOT_ACCEPTED",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_TRANSPORT_UNAVAILABLE"
      ],
      "acceptInvite": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_NO_RELAY_AVAILABLE",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_SESSION_FAILED",
        "E_SDK_INVITE_TIMEOUT",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_TRANSPORT_UNAVAILABLE"
      ],
      "acknowledgeMessage": [
        "E_SDK_NOT_STARTED",
        "E_SDK_CLIENT_STOPPED",
        "E_SDK_NOT_CONFIGURED",
        "E_SDK_INVALID_ARGUMENT",
        "E_SDK_UNKNOWN_MESSAGE",
        "E_SDK_RECEIVE_STATE_FAILED",
        "E_SDK_INTERNAL",
        "E_SDK_UNKNOWN_CODE"
      ]
    }
  },
  "futureQualification": {
    "controlledQualification": {
      "owner": "section 10.1 controlled qualification paragraph",
      "preregisteredFields": ["connectTimeoutMs", "perRelayTimeoutMs", "maxAttempts", "deadlineMs"],
      "rule": "freeze all four exact valid values before controlled qualification; no tuning, formula change, favorable outcome selection or default derivation from its data; subsequent outcome report verbalizes exact values and failed/incomplete gates",
      "status": "future obligation, not execution or authorization"
    },
    "measurementCampaign": {
      "owner": "section 10.1",
      "status": "future separately authorized campaign; no defaults or runtime result here",
      "measure": "factory invocation to first useful frame; bootstrap separately",
      "censoring": "right-censored timeouts; fraction and all attempts declared; excluded from conditional percentile, never hidden",
      "excludeRelayWhen": [
        "successful connections < 20",
        "censoring > 5%",
        "successes/attempts < 0.95",
        "publish calls without positive OK > 25%",
        "zero acceptances"
      ],
      "minimumEligibleRelays": 2,
      "estimator": "nearest-rank ceil(0.95*n_success) per eligible relay; maximum of per-relay p95, not pooled; maximum positive-OK median from same relays",
      "derivation": "connect round up max p95 * 1.5 to 5000, floor 10000; >120000 not derivable; perRelay round up connect + ceil(max OK median) to 5000; candidate attempts 3; deadline round up attempts * perRelay to 10000; any range/constraint violation not derivable",
      "successOnlyEvidence": "insufficient without full attempt/censoring/eligibility evidence; no unconditional percentile or default"
    },
    "browser": {
      "owner": "section 10.2",
      "status": "future separate browser package; no Node qualification inherited; no prototype integration",
      "checks": [
        "exact desktop/mobile browser and OS versions",
        "each JavaScript security level separately",
        "existing WASM and loader",
        "resource loading and CSP",
        "secure contexts and ws/wss mixed content",
        "storage support, quotas, eviction and lifecycle/origin persistence"
      ],
      "nonClaims": [
        "installable PWA",
        "background operation",
        "closed-app receipts",
        "push",
        "page-launched Tor",
        "client onion service"
      ]
    }
  },
  "conformanceChecks": [
    "sdkImportClosureExact",
    "torRuntimeNetworkTraps",
    "factoryDirectUrlUnchanged",
    "torCanonicalUrlContextEqual",
    "creationFaultInvalidConfig",
    "historicalStartCodesUnchanged",
    "torContainedStartBeforeNetwork",
    "socksRfc1929Only",
    "noUpstreamSharingBetweenIdentities",
    "adapterConstructionErrors",
    "adapterCleanInstallWithPeer",
    "adapterCleanInstallWithoutPeer",
    "adapterBrowserBundleExcluded"
  ]
}
```
<!-- styx-m3-sdk-interface-json:v1:end -->

## 12. Conformance

A conforming implementation (card `I-SDK`) and its tests demonstrate at least: every code of `resultCodes` is reachable or is shown unreachable by construction for that method; every method returns the envelope and never rejects or throws; unknown codes, states and outcomes from a stubbed component or port fail closed as in §5.3; every delivery state and allowed transition is exercised and no other transition occurs; `shutdown()` reports every non-terminal item as `LOST_ON_SHUTDOWN` and leaves no timer, connection or listener active; a hung relay does not delay the per-relay outcome of another relay; `start()` rejects a non-empty storage port; no secret key material is passed to the SDK; and the static import check of §9 passes for every lane file.

A conforming validator of the record in §11 rejects: an unknown or missing field; a duplicate key; a code, state, outcome, event kind or port method outside the closed lists; a state without `terminal`; a transition from a terminal state; a transition target outside `deliveryStates`; a method code outside `resultCodes`; a method missing from `methods`; and any `outerBounds` value different from the one above. A conforming implementation never returns, from a method, a code outside that selected version's own `methodsByVersion[version][method]` list in the record; such a return is a conformance failure, not merely a validator concern.

M3-INVITE conformance additionally covers every wire refusal and Model B call in #525, all five-or-none port members, nine client members/22 result codes (ten and 27 since interface 0.4.0), old-version rejection, exact accepted indices and newest/tie selection, host-time bounds with faulty clocks, shutdown order with pending delivery and invitation work, and the single real-engine flow with equal exported secrets, seal/open, rejected credential/Welcome and fresh-state retry. The cleartext test identity port proves no confidentiality.

Conformance of the Tor profile demonstrates: a client created with
`styx-m3-sdk/0.4.0-experimental` rejects a `transport` configuration and a remote onion endpoint with
`E_SDK_INVALID_CONFIG`, while a client created with `styx-m3-sdk/0.5.0-experimental` rejects the
onion in the direct profile with `E_SDK_PROFILE_VIOLATION`; a Tor configuration that omits any of the
four timing fields, or that carries `publicRelayHosts`, is rejected at creation with zero attempts
started; `isKnownResultCode` answers per version and returns `false` for an unknown version string
without throwing; the factory is called synchronously, a throw, promise, non-object or incomplete
return immediately exhausts that endpoint's transport budget, with public codes only under §5.5,
and a conforming factory emits no callback before returning; `context` is frozen with exactly the five
declared members and the isolation credential is stable across reconnections of one instance and
different for another identity, endpoint, purpose or instance; the onion checksum, length, base32
alphabet, case and version byte are each rejected on mutation and no normalisation rescues them; the
endpoint identity is one serialisation, so an explicit default port creates no second relay and loses
no cursor; `close()` is called on every abandoned socket, the release confirmation is awaited for at
most `L`, then `R_clean` is reserved without extending the enclosing bound; and the transitive import
closure of `styx-js/src/sdk/index.js` equals §9.1's exact completed inventory, not merely a set
excluding `styx-js/src/transport/tor/**`.

Named future checks additionally include `sdkImportClosureExact` and `torRuntimeNetworkTraps`
(§9.1), `factoryDirectUrlUnchanged`, `torCanonicalUrlContextEqual`,
`creationFaultInvalidConfig`, `historicalStartCodesUnchanged`, `torContainedStartBeforeNetwork`,
`socksRfc1929Only` (greeting, selection, ASCII fields, authentication status and refusal of alternatives),
`noUpstreamSharingBetweenIdentities` (identity/credential binding of sockets, streams and pools,
including same-endpoint calls, reconnection, retirement and replacement; no rebinding in place),
`adapterConstructionErrors` (invalid-input precedence, successful import without peer and synchronous
missing-peer error at construction), `adapterCleanInstallWithPeer`, `adapterCleanInstallWithoutPeer`
and `adapterBrowserBundleExcluded`. The two clean installs must preserve the five historical
exports and add both new subpaths. These checks and the future campaign/browser clauses of §10.1
and §10.2 are obligations, not results from this documentation change.


This version adds the closed version set and the predicate parameter of §3, the `transport` configuration
field of §4.1, §4.4 to §4.6, the two 0.5.0 result codes with their per-method rows of §5.2 and §5.4, the Tor
rows and rules of §9, the Tor paragraphs of §10, the corresponding entries of the §11 record and this
paragraph, under its own scope extension and its exact-contract approval on the lane's act record. It changes no entry point, method, code, state, transition,
per-relay outcome, public event kind or field, port method or outer bound that interface 0.4.0
already fixes, apart from the expressly authorized rejection of remote onions in DIRECT in both
versions; 0.4.0 method/code sets otherwise remain unchanged. Rollback reverts only this documentation
delta, preserving the inherited contracts and provenance. These bytes remain output candidates until
separately exact-head hash-ratified.

## 13. Authority and ratification

This contract implements card `C-SDK` of the M3 scope record (Issue #400 comment `5950987413`) under the owner act in Issue #400, on base `m3/integration` at `e0fe27ae1b02ad35d80fa70cbb0f2ac64fbf812a`. Its only file is `docs/architecture/m3/sdk-interface.md`.

M3-PUBLIC-RELAYS #522 produces version 0.2.0 under #400/6489853937 and the cited public relays act. The historical 0.1.0 ratification is not a ratification of these new bytes; the new C-SDK and C-DLV hashes remain output candidates pending a separately marked owner output ratification. Historical O-SCEN3 and C-PREV pins are unchanged.

The final file SHA-256 must be owner hash-ratified by a `styx-m3-ratification:v1` comment on #400 before `C-DLV` relies on it as ratified and before any dependent implementation. Any byte change voids that ratification. Removing this file fully rolls back `C-SDK`; no code, dependency or persisted bytes are introduced.

M3-INVITE #525 amends only the enumerated sections under #400/6544668029, scope replacement 5 #400/6544596450 and the existing #317/6316724633 act. The version-0.2.0 predecessor is integrated and ratified by #400/6544441411. These version-0.3.0 bytes remain output candidates until separately exact-head hash-ratified; historical O-SCEN3/C-PREV citations remain unchanged.

M3-RECEIVE-1 (contract #557, shared normative source #556) amends only §2, §3, §4, §5, §7, §8, §10 (the non-claim qualifier), §11 and this section, under the scope extension #400/6629916795 and its exact-contract approval; version 0.4.0 replaces 0.3.1. The §9 import exceptions for the reference adapter and its tests are not part of it. These bytes remain output candidates until separately exact-head hash-ratified.

M3-RECEIVE-2 (contract #570, shared normative source #556) amends only §9 (the reference-adapter import exception), the `imports` entry `referenceReceiveException` of the §11 record and this section, under the scope extension #400/6723784844 and its exact-contract approval; the interface version, every method, code, event, port method and the wire stay unchanged. These bytes remain output candidates until separately exact-head hash-ratified.
