# M3 early-lane delivery-layer contract

Status: normative candidate for card `C-DLV` of the M3 early lane. It is experimental and versioned with the SDK, and it makes no stability promise to third parties. Dependent implementation stays blocked until the owner hash-ratifies the SHA-256 of this exact file and every other `beforeImplementation` gate of the M3 scope record is met.

## 1. Scope and boundaries

This document fixes the delivery layer behind the public SDK interface: outbound queue states and their timing, retransmission and backoff bounds, receipts and acknowledgements, duplicate handling, parallel multi-relay publish and subscribe with per-relay timeouts, per-relay outcome reporting, the process-lifetime limit, the SDK-internal non-normative on-wire structures, and the requirements for the loopback relay test harness that card `T-RELAY` builds. **MUST**, **MUST NOT** and **REJECT** are normative.

It is authorized by the owner act in Issue #400 §2(b) and implements card `C-DLV` of the M3 scope record (#400 comment `5950987413`). It sits behind public SDK interface `docs/architecture/m3/sdk-interface.md` (card `C-SDK`, version 0.3.0 candidate SHA-256 `fba08e698bb6801695af1c5a3efc2c774a10c57b72e023ff560be30421cf61f1`, amended by M3-INVITE #525 under prospective approval #400/6544668029; its version-0.2.0 predecessor was integrated and ratified by #400/6544441411). The historical version 0.1.0 was ratified by #400/5960945402; that ratification does not ratify the new bytes. The new C-SDK and C-DLV output hashes require a separately marked owner output ratification and remain candidates until then. That document is called "the interface" below, and its section numbers are cited as "interface §n".

This document fixes the values and rules that the interface assigns to `C-DLV` (its record field `ownedByCDlv`), plus internal delivery parameters that serve them (the inbound pending bound, the inbound cost bounds, the barrier failed-id bound and the relay supervision interval, internal implementation limits that change no public bound, no guarantee and no item of `cDlvMayNotChange`), and nothing that the interface reserves to itself (`cDlvMayNotChange`). It does not add, remove or rename any entry point, configuration field, method, result code, delivery state, transition, per-relay outcome, public SDK event kind or field, port method, outer bound or allowed import of the interface (its record field `cDlvMayNotChange`). Where this document and the interface could be read differently, the interface wins, and the difference is a defect of this document.

It is not protocol authority. It selects no Styx protocol semantic, no Marmot or Nostr envelope standard, and no normative wire or persisted format. It introduces no cryptographic construction: it uses only SHA-256 digests and BIP-340 Schnorr signatures over Nostr event ids, the construction that the existing transport code already uses to sign Nostr events. It obtains every signature from the injected identity port and verifies signatures only on inbound structures, with `schnorr.verify` as interface §9 allows.

Invitation cryptography is delegated entirely to caller session and identity ports (interface §8). Experimental kind 4743 KeyPackages and kind 4744 Welcome rumors in the caller's 13/1059 layers are SDK-internal only. This layer does not implement MLS, NIP-44 or NIP-59, select Marmot semantics or claim compatibility.

## 2. Outer bounds

The outer bounds of #400 §2(b), restated in interface §2, bind every rule below:

1. Every outbound item has a finite attempt count (`maxAttempts`, at most 10) and a finite deadline (`deadlineMs`, at most 600 000 ms). When either is exhausted without the item's success state, the item reaches a terminal failed state. There is no unbounded retransmission.
2. No exactly-once, ordering or cross-restart guarantee. The duplicate suppression of §8 is a bounded, best-effort, per-process measure and is not an exactly-once claim. This stays the default without `ports.receiveState`. With it, the conditional durable-receive exception of interface §2 bound 2 and §8.5 applies to inbound kind-4741 events only, as §7.4 implements it: an admitted event whose `stage` completed durably stays recoverable locally across stop, restart and crash, no id whose outcome was durably committed is opened again, and every committed application result is redelivered until it is acknowledged; it adds no completeness, global ordering or exactly-once claim.
3. Relay acceptance (`RELAY_ACCEPTED`, `RELAY_ACCEPTED_AWAITING_RECEIPT`, per-relay `ACCEPTED`) and recipient receipt (`RECIPIENT_RECEIPT_RECEIVED`) are distinct. A valid receipt establishes only that a structure signed with the recipient identity's key acknowledged this message's event id (§7.3). A conforming recipient SDK sends a receipt only after it opened the message and emitted `MESSAGE_RECEIVED` (§7.2), but the sender cannot verify that. Neither relay acceptance nor a receipt proves that a person read the message.
4. Process lifetime only. Every queue, timer, window and record of this document lives in the memory of one client in one process. On an explicit, orderly `shutdown()` every non-terminal item is reported as `LOST_ON_SHUTDOWN`. After a crash or abrupt termination nothing is reported and nothing is recovered; no claim is made for that case. The sole exception is the receive state that the caller's `ports.receiveState` holds under bound 2; the outbound queue is never recovered.
5. No normative wire format. The structures of §6 are SDK-internal, experimental and versioned with `SDK_WIRE_VERSION`, independently of the interface version string. They are not a Styx protocol semantic and not a Nostr standard.
6. Relay URLs reach the delivery layer only from `config.relays`. No module contains a relay URL literal, a default relay list or a fallback relay. Hosts are loopback IP literals or caller-allowlisted `wss:` hosts under interface §4.1, with no host literal or default list in lane code; lane tests, preview and examples remain loopback-only.

### 2.1 G3 qualification for managed persisted MLS state (Issue #599)

The managed archive policy of C-SDK §2.1 takes precedence over resume/recovery
language below for the shipped reference receiver. On every persistent open or repeated
load, both managed ports are contained before persisted bytes are used. Archived plaintext
and metadata remain readable; no pending MLS input, new encrypted snapshot, invitation,
KeyPackage, outer event, receipt or `receiptDone` is produced. Public emission methods
collapse this refusal into `E_SDK_SESSION_FAILED`; receipt paths remain silent without
consuming the obligation, including shutdown. Every emission path checks the identity latch
before effects and rechecks after awaited/untrusted calls. A new signer/client does not
clear containment; managed wrappers propagate it by `linkContainment`.

Fresh runtime durable operations retain their storage/order/candidate guarantees until
restart. Candidate validation uses only a confined copy of the current live authority;
after durable commit it is reapplied on the original engine. A difference or failure
contains the adapter rather than installing a restored live candidate. Reading archive
plaintext is independent from processing new MLS traffic.

Persisted records provide no verified complete-output replay authority. Ciphertext-only
records, digests, flags, authenticated snapshots and owed receipts cannot authorize replay
or reconstruction. The positive retry case is limited to the complete event already
constructed in a live in-memory attempt, with identical bytes and existing attempt/expiry
checks: no new MLS encryption, nonce, timestamp, signature or receipt. Caller-owned ports
outside managed identity propagation remain trusted caller code; no self-reported flag or
callback qualifies them. No stored format, public enumeration, version or schema changes.

## 3. Parameters, bounds and defaults

Every value below is a positive safe integer. A configured value outside its bounds REJECTs at `createStyxClient` with `E_SDK_INVALID_CONFIG` (interface §4.1). An absent `delivery` field takes its default.

| Parameter | Minimum | Maximum | Default | Notes |
| --- | --- | --- | --- | --- |
| `maxAttempts` | 1 | 10 | 5 | Publication attempts per item (§4.3). |
| `deadlineMs` | 30 000 | 600 000 | 120 000 | From the admission clock reading (§4.4). The minimum equals the maximum of `perRelayTimeoutMs`, so no combination of in-bound values needs a cross-field rule. |
| `perRelayTimeoutMs` | 11 000 | 30 000 | 12 000 | Per relay, per attempt (§5.3); also the `start()` connection-phase bound, and at least twice the port-call timeout. The minimum exceeds `RelayPool`'s fixed 10 000 ms host-timer connection timeout, so the host-time bound of §5.2 on waiting for connection attempts never exceeds one per-relay timeout of host time. |

`receiptMode` defaults to `RELAY_ACCEPTANCE_ONLY`, the mode that claims less.

**Tor profile.** With `transport.profile = 'TOR_SOCKS5_ONION'` (interface §4.4) the four timing
fields are mandatory and explicit, take no default at any level, and are bounded differently:

| Parameter | DIRECT (unchanged) | Tor profile |
| --- | --- | --- |
| `connectTimeoutMs` | 1 000–10 000, default 10 000 | 10 000–120 000, explicit, no default |
| `perRelayTimeoutMs` | 11 000–30 000, default 12 000 | 15 000–180 000, explicit, no default |
| `deadlineMs` | 30 000–600 000, default 120 000 | 60 000–600 000, explicit, no default |
| `maxAttempts` | 1–10, default 5 | 1–3, explicit, no default |

An omitted, out-of-range or non-integer field REJECTs at `createStyxClient` with
`E_SDK_INVALID_CONFIG`, with zero attempts started. Three cross-field constraints apply to the Tor
profile and to no other: (1) `connectTimeoutMs < perRelayTimeoutMs`; (2)
`maxAttempts × perRelayTimeoutMs ≤ deadlineMs`; (3) `deadlineMs ≥ perRelayTimeoutMs + W`, where `W`
is the deadline margin fixed below. A violation REJECTs with `E_SDK_INVALID_CONFIG`. Constraint 2
deliberately excludes signing and backoff, so the deadline may truncate the last attempt; that is the
intended reading and not a defect. In the direct profile none of the three constraints applies and
every direct range and default above is unchanged. The Tor ranges are a design choice: the negative
transport report qualifies none of them, no value, percentile or duration is derived from it, and a
number this document fixes that the bench later cannot confirm is corrected by a new act, never
weakened silently.

**Deadline margin `W`.** `W = P = floor(perRelayTimeoutMs / 2)`. Constraint 3 requires `W` to be at
least `P`; the minimum is chosen because `P` is already the upper bound of every port call, so
`perRelayTimeoutMs + P` is exactly the longest time in which one attempt can settle by adding its own
timeout to the last port call still in flight. A larger `W` adds no demonstrable property and only
widens the window in which the deadline can truncate the last attempt, because the last attempt starts
at the same moment whatever `W` is; the rejected alternative is `W = 2P`. With `W = P`, constraint 3 reads `deadlineMs ≥ perRelayTimeoutMs + floor(perRelayTimeoutMs / 2)`. That exact form, and not a rounded `ceil(1.5 × perRelayTimeoutMs)`, is the rule: on integer inputs the two disagree, for example `perRelayTimeoutMs = 40001` admits `deadlineMs = 60001` under the first and would require `60002` under the second.

**Cleanup limit `L` and cleanup reserve `R_clean`.** `R_clean = 1 000 ms`, reusing the fixed terminal
processing slack already defined in this document rather than introducing a new constant.
`L = P − R_clean = floor(perRelayTimeoutMs / 2) − 1 000`, the wait for the release confirmation of
interface §4.4: strictly below `P`, with `L + R_clean ≤ P`, so the adapter force-closes at `L`'s
expiry and then has the whole reserve to release its resources and receive `onclose`. With
`perRelayTimeoutMs = 15 000`, the minimum of the Tor range, `P = 7 500` and `L = 6 500`. The rejected
alternative is a proportional reserve such as `P / 4`, which makes the value configuration-dependent
without a demonstrable gain. `BOUND.dispose = perRelayTimeoutMs + P` remains sufficient and is not
widened. The same limit and reserve apply to a factory client in the direct profile: the wait for a release
confirmation is a property of the factory contract, not of the Tor profile, so a direct client created
with a factory uses `L` and `R_clean` too, while a direct client without a factory keeps its historical
bounds unchanged. In `acceptInvite` the deadline starts before the connection phase, so a Welcome already
available when constraint 3 is evaluated must still be joined: the boundary of constraint 3 is a
configuration boundary, never a justification for truncating an attempt that has already received its
answer.

**Validator rules for the two profiles.** The record of §12 and its conforming validator carry two
profile rules. A direct parameter is described by its minimum, its maximum and its default, and the
historical cross-field rule that the `deadlineMs` minimum is not below the `perRelayTimeoutMs`
maximum stays in force for that profile. A Tor parameter is described by its own minimum and
maximum, by the marker that it is mandatory with no default, and by the three cross-field
constraints of this section evaluated on each configuration; the historical cross-field rule is a
direct-profile rule and does not apply to the Tor profile, whose own constraint 3 already implies
it. A validator that applies the direct-profile rule to a Tor configuration rejects the delivered
Tor ranges: that is a defect of the validator, not of the ranges, and it must represent a mandatory
parameter with no default rather than inventing one.

**Nominal duration of the initial connection phase.** The initial connection phase waits the full
`perRelayTimeoutMs` unless it is disposed, so its nominal duration on the configured clock is
`perRelayTimeoutMs`: between 15 000 and 180 000 ms in the Tor ranges, with the host backstop of
§5.2, even when an opening or a refusal arrives earlier. An early callback from an injected clock can
conclude it before the corresponding wall-clock duration, even without disposal. This document
introduces no early termination of the initial phase, and a request rejected before the phase does
not have this duration. No share of that duration is attributed to Tor, and no estimate of it is
derived from the negative transport report.

Fixed values (not configurable in this version):

| Value | Fixed at | Meaning |
| --- | --- | --- |
| Port-call timeout | `floor(perRelayTimeoutMs / 2)` of the client's effective value (5 500 ms to 15 000 ms; 6 000 ms by default) | Enforced with the host `setTimeout`, never with the clock port (interface §8). Two sequential port calls together never exceed `perRelayTimeoutMs`, which never exceeds `deadlineMs` (§4.4). |
| Receipt drain bound | the port-call timeout (`floor(perRelayTimeoutMs / 2)`, 6 000 ms by default) | From the synchronous `shutdown()` call on the host `setTimeout`, never the clock port; owed receipts only (§7.2). |
| Payload maximum | 65 536 bytes | `send` with a larger `payload` returns `E_SDK_PAYLOAD_TOO_LARGE`. |
| Queue bound | 256 non-terminal items per client | A `send` that would exceed it returns `E_SDK_QUEUE_FULL`. |
| Terminal processing slack | 1 000 ms | §4.4. |
| Deadline margin `W` (Tor profile) | `floor(perRelayTimeoutMs / 2)` | §3; constraint 3 of the Tor profile. |
| Cleanup limit `L` (Tor profile) | `floor(perRelayTimeoutMs / 2) − 1 000` ms | §3; the wait for the release confirmation of interface §4.4. |
| Cleanup reserve `R_clean` (Tor profile) | 1 000 ms | §3; with `L + R_clean ≤ floor(perRelayTimeoutMs / 2)`. |
| Backoff base | 1 000 ms | §4.3. |
| Backoff cap | 30 000 ms | §4.3. |
| Inbound duplicate window | 4 096 event ids per client | §8. |
| Inbound pending bound | 1 024 frames per client | §7.1. |
| Inbound frame cost maximum | 1 048 576 cost units | §7.1; the retained cost of one queued frame, by the rule of §7.1. |
| Inbound retained cost maximum | 16 777 216 cost units per client | §7.1; the summed cost of the queued frames, the frame in validation and the messages waiting for an audience. |
| Barrier failed-id bound | 4 096 distinct event ids per relay | §5.4, with `ports.receiveState` only. |
| Inbound content maximum | 349 528 characters | §7.1 step 1; the standard base64 length of 262 144 bytes. Only the length of the `content` string is read. |
| Relay supervision interval | 1 000 ms | §5.2. |
| Catch-up interval | 10 000 ms | §5.4; clock port only, best effort, no host backstop. |
| Catch-up margin | 120 s | §5.4; overlap before a relay's local-clock cursor. |
| Receive retry interval | 10 000 ms (the catch-up interval) | §7.4, with `ports.receiveState` only: periodic pass over `PENDING` entries and per-entry in-run retry budget; clock port only, no host backstop. |
| Redelivery interval | 60 000 ms | §7.4, with `ports.receiveState` only: redelivery pass of unacknowledged `READY` entries; clock port only, no host backstop. |
| Receive-state bounds | five port-call timeouts; two port-call timeouts | §7.4, with `ports.receiveState` only: five port-call timeouts bound `acknowledgeMessage`; the shutdown and failed-`start()` waits for the open unit, the write chain and a receipt in progress use the existing settle bound of two port-call timeouts, so the shutdown bound does not grow. |
| Reconnect interval | the backoff schedule of §4.3, by consecutive failures of that relay, capped at 30 000 ms | §5.2. |

The SDK does not inspect the size of a ciphertext or a plaintext that the session port returns (interface §8.2). Relays may refuse large events; such a refusal is an ordinary relay outcome (§5.3). Inbound, the SDK reads only the length of an event's `content` string (§7.1 step 1), never ciphertext bytes; a sender whose session port returns more than 262 146 bytes (whose base64 exceeds 349 528 characters) publishes an event that conforming recipients discard, and the sender is not told.

Invitation fixed bounds: KeyPackage lifetime 3 600 seconds; KeyPackage `created_at` at most 600 seconds after the local clock (§6.5); KeyPackage bytes 1–65 536; Welcome and ratchet-tree bytes each 1–262 144; gift-wrap content at most 1 048 576 characters; at most 1 024 unexamined candidate events per invitation operation and at most 4 096 remembered wrap digests per acceptance (§7.1). Port returns obey the same bounds; a violation is that port's failure, except a failing unwrap candidate is ignored. These bounds do not limit existing delivery ciphertext.

## 4. Outbound queue

### 4.1 Queue states

The delivery layer has no internal queue state of its own. Each internal queue state is exactly one state of the interface's closed `DeliveryState` enumeration (interface §6.1), and every transition below is one of the interface's allowed transitions:

| Interface state | Queue meaning in this layer |
| --- | --- |
| `QUEUED` | Item stored; waiting for its first attempt or for a scheduled retry. |
| `IN_FLIGHT` | One attempt in progress (§4.3): building or signing the event (first attempt only), or waiting for per-relay outcomes. |
| `RELAY_ACCEPTED_AWAITING_RECEIPT` | `RECIPIENT_RECEIPT` mode, at least one relay acknowledged; waiting for a valid receipt (§7.3). No further publication. |
| `RELAY_ACCEPTED` | `RELAY_ACCEPTANCE_ONLY` mode, at least one relay acknowledged. Terminal success. |
| `RECIPIENT_RECEIPT_RECEIVED` | Valid receipt accepted (§7.3). Terminal success. |
| `FAILED_NOT_ACCEPTED` | Terminal: attempts exhausted, next attempt would start at or after the deadline, deadline reached, or a fault, all before any acceptance was recorded for the item. After this state is recorded, `OK` frames for the item are ignored and the only remaining relay-outcome change is `PENDING` → `TIMED_OUT` at the attempt timeout (§5.3), so no relay becomes `ACCEPTED` after the item failed. |
| `FAILED_NO_RECEIPT` | Terminal: acceptance recorded in `RECIPIENT_RECEIPT` mode, then the deadline was reached without a valid receipt, or a fault occurred. |
| `CANCELLED` | Terminal: `cancel` (§4.6). |
| `LOST_ON_SHUTDOWN` | Terminal: non-terminal at an orderly `shutdown()`. |

### 4.2 Admission (`send`)

`send` runs, in this order, and stops at the first failure with the interface code shown; no item exists after a failure (interface §5.2):

1. argument validation (`E_SDK_INVALID_ARGUMENT`, `E_SDK_PAYLOAD_TOO_LARGE`);
2. queue bound (`E_SDK_QUEUE_FULL`), counting non-terminal items and admissions still in progress, so concurrent `send` calls cannot exceed it;
3. the pre-write clock reading `clock.now()`; an invalid clock value is `E_SDK_INTERNAL` (interface §8.4), and nothing has been written. It gives the `createdAt` and `deadlineAt = createdAt + deadlineMs` of the record that step 4 stores and of a residual item of a failure at step 4 or 5; no timer is armed at this reading;
4. `storage.put(record)` with the record of §6.4, whose `ciphertext` is `null` because nothing has been sealed yet, bounded by the port-call timeout (`E_SDK_STORAGE_FAILED`);
5. the admission clock reading: `createdAt = clock.now()` and `deadlineAt = createdAt + deadlineMs`; an invalid clock value is `E_SDK_INTERNAL`. In the same synchronous step the SDK arms the item's deadline timer on the clock port (`deadlineMs`) and its host `setTimeout` backstop (`deadlineMs + 1000`) of §4.4;
6. `session.seal({ recipient, plaintext })`, bounded by the port-call timeout; a return other than `{ ciphertext }` with a non-empty `Uint8Array` is a malformed value (`E_SDK_SESSION_FAILED`, subject to §4.5).

The record is stored before the payload is sealed, so a failed or timed-out `put` is never followed by `seal` and never consumes session state; a seal is spent only for an item that `put` stored. Every failure at step 4, 5 or 6 happens after `put` may have written, so the SDK then calls `remove` once and, if that removal cleans up (§4.5), resolves the code of the failed step and leaves no item. If that removal also fails, `send` resolves `E_SDK_STORAGE_FAILED` (`E_SDK_UNKNOWN_CODE` when the removal return or the failed step carried an unknown value, §4.5) and the residual-item rule of interface §5.2 applies: the SDK records the item in its in-memory view directly as `FAILED_NOT_ACCEPTED` with that code as `lastCode`, emits that one terminal `DELIVERY_STATE_CHANGED` event, and never publishes it. A residual item of a failure at step 6 carries the admission reading of step 5, any other one the pre-write reading of step 3; either is reported at most two port-call timeouts after its reading. On every failure at steps 4 to 6 the timers of step 5, if armed, are cleared.

If `put` has not settled within its port-call timeout, the SDK keeps waiting for that call in the background. Once it has settled, whatever it returned, and the one `remove` above has settled (also when that `remove` outlived its own port-call timeout: `send` resolves within its bound, and this background wait follows the call until it settles), the SDK calls `remove(deliveryId)` once more, bounded by the port-call timeout, unless `shutdown()` has been called by then. That call records no transition, emits no event and changes no method result, and its return is ignored: it only removes a record that a `put` which outlived its bound wrote after the first cleanup. A `put` that settles only after `shutdown()` was called can leave its record in the storage port, which the SDK no longer calls for it. `deliveryId` values are unique only within one client, so these rules assume a storage port used by that client alone: with a port shared by clients, a cleanup `remove` of one client, the first as well as this one, can remove another client's record of the same `deliveryId`, and no claim is made for that case.

No step boundary precedes the issue of `put`: a `send` called after `shutdown()` resolves `E_SDK_CLIENT_STOPPED` (§4.6), and one called before it issues `put`, unless the call reaches it synchronously from the clock port at step 3, in which case nothing has been written, no item exists and `send` resolves `E_SDK_CLIENT_STOPPED`. Once `put` has been issued, `send` completes it as below; no `seal` is called once `shutdown()` has been called, including from the clock port at step 5.

`deliveryId` is the string `d` followed by the decimal value of a per-client counter that starts at 1 and increases by one for every admission that reaches step 4. It is opaque, never reused within the client, never derived from the payload, the recipient or a caller value, and never appears on the wire.

On success the item is `QUEUED` with `attempts = 0` and every per-relay outcome `PENDING`, and `send` resolves `{ deliveryId, state: 'QUEUED' }`. Admission itself is not a transition and emits no event. If `shutdown()` was called while `put` was in progress and `put` succeeded, the stored item takes `QUEUED` → `LOST_ON_SHUTDOWN` at once (§4.6), without steps 5 and 6, so no seal is called; if `shutdown()` is called while `seal` is in progress, the stored item takes `QUEUED` → `LOST_ON_SHUTDOWN` once the seal has settled or timed out, whatever it returned, and the sealed bytes are discarded. In both cases `send` resolves `{ deliveryId, state: 'QUEUED' }`; this takes precedence over the deadline and over a seal failure. It applies only to an item that `put` stored: if `put` fails and the one `remove` also fails, the residual-item rule of interface §5.2 (above) takes precedence over `shutdown()`, and that item is reported only as `FAILED_NOT_ACCEPTED` with `lastCode: 'E_SDK_STORAGE_FAILED'` (or `E_SDK_UNKNOWN_CODE`). Otherwise, if either deadline timer fired while `seal` was in progress, the item takes `QUEUED` → `FAILED_NOT_ACCEPTED` at once with `lastCode: null` (one event). Otherwise the first attempt is scheduled with `queueMicrotask`, not with the clock port, so it starts without waiting for an injected timer.

### 4.3 Attempts, retransmission and backoff

- An attempt starts by moving the item `QUEUED` → `IN_FLIGHT` and incrementing `attempts`. `attempts` never exceeds `maxAttempts`.
- **Transport budget, phases and attribution.** The transport budget of §4.7 is per relay set and per
  endpoint. Each attempt is attributed to the phase in which it **started**, never to the phase of
  its outcome callback: an attempt started in the initial connection phase whose outcome is reported
  during operation is not an operational attempt, and an initial outcome, however late, is never the
  exhaustion of the transport budget. On entering operation the consecutive-failure counter of every
  endpoint starts at zero, so an ordinary failure of an attempt started in the initial phase never
  increments it, even when its outcome arrives during operation. A structural refusal of the factory
  is the single exception and exhausts that endpoint's budget immediately, in any phase. A relay-only
  error neither consumes nor exhausts the transport budget. An explicit relay-class cause
  (`TARGET_UNREACHABLE`, `UPGRADE_REFUSED`) proves progress beyond the proxy and resets that
  endpoint's transport counter and terminality, even if the relay stays unreachable. An absent or
  unknown cause is relay-classified but proves no recovery: it is neutral and neither increments nor
  resets the counter or the terminality. Three consecutive transport failures of attempts started in
  operation, interrupted by an explicit relay cause or by any successful opening, exhaust that
  endpoint's budget; a successful opening also resets its transport counter and terminality. A
  The order matters and the exact sequences are these, where `T` is a transport failure of an attempt started in operation, `R` an explicit relay-class cause and `unknown` an absent or unknown cause: `T,T,R,T` leaves the counter at one; `T,T,unknown,T` reaches three, because the unknown cause is neutral between failures; `T,T,T,R` clears the exhaustion and the relay-only failure that follows is not attributed to the proxy.
- On the first attempt only, the SDK builds the outbound message event of §6.2 and obtains its signature from `identity.sign({ digest })`, bounded by the port-call timeout. A return other than a 64-byte `Uint8Array` is a malformed value and moves the item to `FAILED_NOT_ACCEPTED` with `lastCode: 'E_SDK_IDENTITY_FAILED'` (subject to §4.5). The SDK does not verify its own outbound signature (interface §8.3 and §9 allow `schnorr.verify` for inbound structures only); a signature that relays refuse yields `REJECTED` outcomes. The signed event is kept with the item. Every retransmission republishes exactly these bytes, so retransmissions carry the same event id and never call `seal` or `sign` again.
- The attempt timeout is armed when the attempt starts publishing: on the first attempt, after `identity.sign` has returned a valid signature; on later attempts, when the attempt starts. No attempt timeout runs while the signing call is in progress, so no attempt can time out or be retried before its event is signed, whatever the clock port does; the signing call is bounded on host time by the port-call timeout (interface §8), and the deadline (§4.4) keeps running. If the deadline, `cancel` or `shutdown()` makes the item terminal while signing is in progress, the signing continuation does nothing further (§4.5) and its signature is discarded. If signing fails, the item becomes terminal as above: no relay was published to and no attempt timeout was armed, so no relay outcome of that attempt is set and none becomes `TIMED_OUT`; every entry keeps `PENDING`, the value every entry has from admission until a relay outcome is set, and here means only that the event was never published.
- The attempt publishes the signed event in parallel to every configured relay (§5.3). Its publication phase ends at the first of: one relay reports `ACCEPTED`; every relay has a non-`PENDING` outcome for this attempt; the attempt timeout of `perRelayTimeoutMs`, armed when publishing starts, has elapsed, measured on the clock port with a host `setTimeout` backstop of the same delay (every relay still `PENDING` becomes `TIMED_OUT`). Without an acceptance, the attempt ends with its publication phase. An acceptance never clears the attempt timeout: the relays still `PENDING` keep settling and become `TIMED_OUT` when it elapses (§5.3), in every mode.
- If the publication phase ended with an acceptance, the item moves to `RELAY_ACCEPTED` (mode `RELAY_ACCEPTANCE_ONLY`) or `RELAY_ACCEPTED_AWAITING_RECEIPT` (mode `RECIPIENT_RECEIPT`). No retransmission ever happens after an acceptance is recorded: the accepting attempt is the item's last, whatever the value of `attempts`, and no further attempt can start.
- In `RECIPIENT_RECEIPT` mode an attempt that records an acceptance is the item's last attempt, and it does not end at the acceptance: its publication phase ends there (the item moves `IN_FLIGHT` → `RELAY_ACCEPTED_AWAITING_RECEIPT` and nothing is published again), and the attempt itself ends only at a valid receipt (`RECIPIENT_RECEIPT_RECEIVED`), at the deadline (`FAILED_NO_RECEIPT`, §4.4), at a fault (`FAILED_NO_RECEIPT`, §4.5), at `cancel` or at `shutdown()`. The attempt sequence therefore ends when that accepted attempt ends, whatever the number of attempts left under `maxAttempts` (interface §6.1 defines `FAILED_NO_RECEIPT` as the terminal state for no valid receipt by the deadline or an unrecoverable fault after acknowledgement), and every way it ends without the success state is a terminal failed state, as interface §2.1 requires: there is no moment at which the attempts are exhausted and the item is neither successful nor terminal. With `maxAttempts` 1, the single attempt either ends without acceptance (`FAILED_NOT_ACCEPTED`) or is accepted and ends at the receipt, the deadline, a fault, `cancel` or `shutdown()`. This matches interface §6.1, which defines `FAILED_NO_RECEIPT` as "no valid recipient receipt arrived by the deadline, or an unrecoverable fault after acknowledgement" and `FAILED_NOT_ACCEPTED` as exhaustion "before any relay acknowledgement", and adds that an item that reached `RELAY_ACCEPTED_AWAITING_RECEIPT` never later reports `FAILED_NOT_ACCEPTED`. In `RELAY_ACCEPTANCE_ONLY` mode the acceptance is the success state and ends the attempt.
- Otherwise, with `n = attempts` (the number of the attempt that just ended), the retry delay is computed by the pure function

  `base(n) = min(1000 × 2^(n−1), 30000)` ms and `delay(n, u) = floor(base(n) / 2) + floor(u × base(n) / 2^33)`,

  where `u` is one `random.nextUint32()` value in `[0, 2^32)`. So `delay(n)` lies in `[base(n)/2, base(n))`: 500–999 ms after attempt 1, 1 000–1 999 ms after attempt 2, 2 000–3 999 ms after attempt 3, 4 000–7 999 ms after attempt 4, 8 000–15 999 ms after attempt 5, and 15 000–29 999 ms after attempts 6 to 9. An invalid random value is `E_SDK_INTERNAL` and moves the item to `FAILED_NOT_ACCEPTED`.
- If `attempts = maxAttempts`, the item moves at once to `FAILED_NOT_ACCEPTED` with `lastCode: null`, without drawing a random value. Otherwise the SDK draws `u`, computes `delay`, and if `clock.now() + delay ≥ deadlineAt` the item moves at once to `FAILED_NOT_ACCEPTED` with `lastCode: null`; else it moves `IN_FLIGHT` → `QUEUED` and the next attempt is armed on the clock port after `delay`.
- Worked example with the defaults (`maxAttempts` 5, `perRelayTimeoutMs` 12 000, `deadlineMs` 120 000) and two relays that never answer, when the clock port's timers fire at their scheduled delays: each attempt publishes for 12 000 ms, and the four retry delays are at most 999 + 1 999 + 3 999 + 7 999 = 14 996 ms, so the fifth attempt ends no later than 5 × 12 000 + 14 996 = 74 996 ms after the first attempt starts publishing. Signing before the first publication adds at most 6 000 ms, and admission before it (`put` and `seal`, each at most 6 000 ms) at most 12 000 ms, so the item is `FAILED_NOT_ACCEPTED` no later than 92 996 ms after `send` is called, well before its 120 000 ms deadline. Retry delays use only the clock port (§4.5); when its timers do not fire, the unconditional bound is the deadline backstop of §4.4: the item is terminal no later than `deadlineMs` + 1 000 ms (121 000 ms by default) of host time after the admission clock reading.

### 4.4 Deadline

At `deadlineAt` (measured on the clock port), a non-terminal item moves to `FAILED_NOT_ACCEPTED` from `QUEUED` or `IN_FLIGHT`, or to `FAILED_NO_RECEIPT` from `RELAY_ACCEPTED_AWAITING_RECEIPT`, with `lastCode: null`. An attempt in progress at the deadline is abandoned; later relay frames for it never change the item's state (§5.3).

As interface §6.1 requires, the SDK also arms a host `setTimeout` of `deadlineMs + 1000` ms (the terminal processing slack) in the same synchronous step as the admission clock reading that sets `createdAt` (§4.2 step 5). The backstop applies the same deadline transition; whichever of the two fires first acts, and the other is cleared. The admission steps after that reading are `seal` and, only after a failed `seal`, one `remove`; each is bounded by the port-call timeout, so together they take at most `perRelayTimeoutMs` ≤ `deadlineMs` of host time, and a residual item of interface §5.2 is reported at most two port-call timeouts, at most `perRelayTimeoutMs` ≤ `deadlineMs`, after the reading that dates it (§4.2), so also before the backstop. Every item therefore reaches a terminal state no later than `deadlineMs + 1000` ms of host time after that clock reading, even if the clock port's timers never fire.

Deadline check before success. Immediately before it records a transition into `RELAY_ACCEPTED`, `RELAY_ACCEPTED_AWAITING_RECEIPT` or `RECIPIENT_RECEIPT_RECEIVED`, or starts an attempt, the SDK reads `clock.now()`. At or after `deadlineAt` it applies the deadline transition above instead, so no success state and no attempt is ever recorded at or after the deadline.

### 4.5 Timers, faults and unknown values

- Retry delays, the deadline, the attempt timeout, the `start()` connection phase, relay supervision and catch-up are armed with `clock.setTimer` and cleared with `clock.clearTimer`. Catch-up is armed only when `start()` succeeds and has no host backstop; a failed `start()` arms none. The deadline (§4.4), the attempt timeout (§4.3) and the `start()` connection phase (§5.2) also have a host `setTimeout` backstop; whichever fires first acts, and the other is cleared. Port-call timeouts use only the host `setTimeout`.
- A storage write that fails during background processing (§6.4) does not undo the transition just recorded. If the item is still non-terminal, it moves at once to its applicable terminal failed state with `lastCode: 'E_SDK_STORAGE_FAILED'`: `FAILED_NOT_ACCEPTED` from `QUEUED` or `IN_FLIGHT`, `FAILED_NO_RECEIPT` from `RELAY_ACCEPTED_AWAITING_RECEIPT`. A failed write of a terminal state changes nothing. An `update` that returns `false` (interface §8.1: the record is absent) is a failed write under this rule. A `remove` that undoes a failed admission succeeds when it returns `true` or `false` (interface §8.1: `false` means the record is absent, so the absence the cleanup needs holds): the method keeps its original failure result, and no residual item and no event exist. Only a `remove` that fails, throws, times out or returns a malformed value leaves a possible residual item, which follows the residual-item rule of interface §5.2 (§4.2).
- An internal fault, or a clock or random value that is invalid, moves a non-terminal item to its applicable terminal failed state (same mapping) with `lastCode: 'E_SDK_INTERNAL'`.
- Unknown values follow interface §5.3 exactly and take precedence over any other code. A code, state or outcome name outside the closed sets of the interface that a lane module of §9 yields, or that a port return carries in a `code`, `state` or `outcome` property, is `E_SDK_UNKNOWN_CODE`: in a method result it is `{ ok: false, code: 'E_SDK_UNKNOWN_CODE' }`, a non-terminal item moves to its applicable terminal failed state with `lastCode: 'E_SDK_UNKNOWN_CODE'`, and during inbound processing it emits `INBOUND_DISCARDED` with `E_SDK_UNKNOWN_CODE`. Any other port return that is not the exact success shape of interface §8 is a malformed value of that port. Values from relays are not lane-module values; a relay frame that is malformed or unexpected is ignored as §5.3, §5.4 and §7.1 specify, which can only lead to `TIMED_OUT`, never to acceptance.
- `lastCode` is `null` for exhaustion, deadline, `CANCELLED` and `LOST_ON_SHUTDOWN`, and otherwise one of `E_SDK_STORAGE_FAILED`, `E_SDK_IDENTITY_FAILED`, `E_SDK_INTERNAL` or `E_SDK_UNKNOWN_CODE`. A success state always has `lastCode: null`.

### 4.6 Retention, continuations, cancel and shutdown

- The SDK's in-memory view of its items is authoritative for snapshots, events and decisions; the storage port mirrors it (§6.4) and is not read back while the client runs. `getDelivery` reads only the in-memory view.
- Every item, terminal ones included, is retained for the client's lifetime, so `getDelivery` returns every item's final state, also in `STOPPED` (interface §4.2). When an item becomes terminal, the SDK drops its ciphertext and signed event from memory.
- **Continuations.** After `shutdown()` has been called, no re-request starts and no asynchronous step starts new delivery work: it records no transition other than those of `shutdown()` itself, publishes nothing and calls no further port except the completion of the `put` or `seal` of a `send` already in progress and the one `remove` of a `send` whose step 4, 5 or 6 failed (§4.2; no later cleanup `remove` of a late `put` starts after the call) and the bounded cleanup of §4.6 and §5.5, except that each owed receipt of §7.2 may start or continue signing and publish once through S6 within the receipt drain bound. Before that, each kind of step checks its own condition when it resumes:
  - a deadline callback (clock or host) acts if its item is still non-terminal, whatever attempts happened since it was armed;
  - an attempt-timeout callback acts on the relay outcomes of its attempt as §5.3 states, whatever the item's state; an `OK` frame acts on them except once the item is `FAILED_NOT_ACCEPTED`, `CANCELLED` or `LOST_ON_SHUTDOWN` (§5.3); either changes the item's state only while the item is `IN_FLIGHT` in that same attempt;
  - a port-call continuation of an attempt (`sign`), a retry timer and the first-attempt microtask act only if the item is still in the state and attempt they started from; otherwise they do nothing further;
  - a `send` or `cancel` continuation follows §4.2 and the `cancel` rule below.
  A terminal item never starts an attempt, publishes or calls a port again, except the write of its own terminal record.
- **`cancel`.** An unknown id returns `E_SDK_UNKNOWN_DELIVERY`; a terminal item returns `E_SDK_DELIVERY_TERMINAL` unchanged. Otherwise the SDK calls `storage.update` with the item's record in state `CANCELLED`, bounded by the port-call timeout. From the call on, no new attempt of the item starts (interface §4.2: `cancel` stops further attempts); a retry that falls due while the write is in progress waits for it. The attempt in progress, its relay outcomes, its acceptance and the deadline continue meanwhile. If the write fails, the failed `cancel` changes nothing: the item keeps whatever state the attempt in progress, the deadline or `shutdown()` gave it, and a retry that fell due meanwhile starts at once, unless the deadline rule of §4.3 applies. If the write succeeds and the item is still non-terminal, the SDK records `CANCELLED` (allowed from every non-terminal state), emits the event and resolves success. If the item became terminal meanwhile, `cancel` resolves `E_SDK_DELIVERY_TERMINAL` and the SDK writes the item's actual terminal record (a failure is ignored), except after `shutdown()` was called: then the `LOST_ON_SHUTDOWN` write of §4.6 step (4) is the item's only further write. If the write fails, `cancel` resolves `E_SDK_STORAGE_FAILED` and the item is unchanged (interface §5.2); the stored record may then differ from the in-memory view, which is never read back. A `cancel` for an item whose cancel write is still in progress resolves with that write's result. A `cancel` still in progress when `shutdown()` is called resolves `E_SDK_CLIENT_STOPPED` once its write has settled, whatever that write returned, and records nothing; the `LOST_ON_SHUTDOWN` write of step (4) is the item's only further write. Relay frames that arrive after cancellation never change the item's state (§5.3). A copy already handed to a relay is not recalled.
- **`shutdown()`** follows interface §4.2 in this order: (1) synchronously at the call, the client stops admitting calls: for call admission it behaves as `STOPPED` from the call on, so every state-changing method called before `shutdown()` resolves returns `E_SDK_CLIENT_STOPPED`, while `getDelivery` and `onEvent` stay allowed as interface §4.2 allows them in `STOPPED` (interface §4.2 does not define calls made while `shutdown()` is in progress; this document fixes the fail-closed `STOPPED` behaviour for them, and `CLIENT_STATE_CHANGED` with `STOPPED` is emitted in step (5)), the inbound frame queue of §7.1 is dropped so no queued frame is parsed or opened afterwards, no new attempt, retry, reconnection or receipt starts except an owed receipt of §7.2 (left running under its receipt drain bound), relay frames received afterwards are ignored, and every admitted non-terminal item takes the transition to `LOST_ON_SHUTDOWN` with `lastCode: null` in the in-memory view, so no item's terminal state waits for the steps below; in the same synchronous step every relay outcome is frozen at its current value (S2; the sole publication exception is S6 `publishDrain` of §7.2), and every delivery timer callback that runs afterwards (attempt timeout and its host backstop, retry, deadline and its host backstop, relay supervision, reconnection, catch-up) does nothing, so the item states and relay outcomes cannot change in the steps below; the port-call timeouts and the `start()` connection-phase timer with its host backstop stay active until the calls they bound have settled, so every port call and every `start()` in progress still settles within its bound and `shutdown()` always reaches its cleanup; the timer handles themselves are cleared in step (4), after the events of step (3), in the order interface §4.2 gives; (2) it waits until every `start()` and `send` call already in progress has resolved. A `start()` in progress stops at its next step boundary (after the port call in progress settles or times out), starts no further port call or connection, closes what it opened as a failed `start()` does (§5.5) and resolves `E_SDK_CLIENT_STOPPED`. A `send` in progress follows §4.2: it has issued its `put` unless the call reached it synchronously at step 3, in which case it resolves `E_SDK_CLIENT_STOPPED` with no item; it completes a `put` or `seal` in progress (and, after a failed `put`, the one `remove`), starts no `seal` after the call, and an item that `put` stored resolves success as §4.2 states and takes `QUEUED` → `LOST_ON_SHUTDOWN` at once; (3) it delivers the `LOST_ON_SHUTDOWN` events to the listeners registered before the call; (4) it concurrently awaits the unchanged inbound-processor `settled()` and its new `drained()` under one host-time bound before the one relay-set disposal (the latter wait resolves when the fixed owed set is published through S6 or abandoned, or the receipt drain bound elapses); it waits until every port call still in progress has settled or timed out, issues the storage writes of the `LOST_ON_SHUTDOWN` records in parallel (failures ignored, each bounded by the port-call timeout), clears every clock and host timer it armed, and closes every relay connection as §5.5 specifies; (5) it emits `CLIENT_STATE_CHANGED` with `STOPPED`, removes every listener registered before the call, releases its ports, transports and timers, keeps an immutable terminal snapshot of each item, and resolves `{ clientState: 'STOPPED', lost }`, where `lost` counts the items of steps (1) and (2). Storage, listener and internal faults never prevent these effects.

The M3-LISTENER exception to the preceding shutdown/continuation rules is limited to the already-reserved in-flight message open/delivery and its post-invocation receipt (§7.2). It starts no further open and retains no plaintext backlog. The existing host-time drain bounds this unit and receipt signing together; unopened ciphertext is dropped.

For M3-INVITE, shutdown step (1) also marks every invitation stopped and freezes each independent relay set (S2 and S6/S7 where present), without shortening its connection phase or clearing its timers. Waits end at the next frame/timer callback; no subsequent port call begins and a settling call's value is discarded. Step (2) does not await invitations. Step (4), after all lost-item events, disposes invitation sets concurrently with delivery disposal; each method resolves `E_SDK_CLIENT_STOPPED`, then shutdown resolves. A late successful join leaves caller session state; no rollback is promised.

### 4.7 Transport budget and attempt settlement

This section applies to a client whose `transport.socketFactory` is present: mandatory in the Tor
profile, optional in the direct profile (interface §4.4). A client without a factory keeps its
historical cycle and its historical retry-or-fail decision unchanged.

The seam through which sockets are created is the public factory of interface §4.4. The internal seam
that creates relay pools is mutually exclusive with it for one client: a client created with a
factory reaches the pool seam only through sockets that factory returned, and a client created
without one never reaches the factory.

The budget is per relay set and per endpoint, counted in consecutive transport failures of attempts
started in operation, with the resets, the neutral cases and the immediate structural exhaustion of
§4.3. Two phases exist for one relay set: the initial connection phase, which makes one attempt per
endpoint and replaces nothing, and operation, for that set's lifetime. `state.losses` remains the
backoff bookkeeping only and is distinct from this budget and from `maxAttempts`.

The historical outbox cycle is preserved: the first attempt runs in a microtask after `QUEUED`, a
retry runs when its backoff falls due, and each attempt starts and increments `attempts` even when
every endpoint has exhausted its transport budget. No waiting state is added, no attempt is suspended
until a reopening, and `QUEUED` is neither a synchronous refusal nor a promise to remain pending
until the deadline. The third transport loss does not by itself make an in-flight delivery terminal
and does not by itself advance that attempt's settlement.

**Attempt settlement.** The one new decision point is `onAttemptSettled(item, attempt)`, evaluated
for the still-current delivery's attempt that has no acceptance.

1. Apply the historical stop, attempt-identity and `IN_FLIGHT` state checks first: a cancellation or
   an acceptance that already changed the state excludes the new decision.
2. Evaluate, without calling any external port, whether every endpoint is transport-exhausted. If it
   is not, run the historical retry-or-fail decision unchanged: even with `maxAttempts` exhausted, no
   new clock reading and no containment guard is taken, and the historical failure with
   `lastCode: null` and its precedence are preserved.
3. If every endpoint is exhausted, use the new branch. Read the clock only under the G3 containment
   guard, before **and** after every access to the configured clock: containment already present, or
   occurring during the access, stops the decision with no new code and no new transition, and the
   historical deadline remains applicable. After each access, and before interpreting any reading or
   fault, recheck the attempt, the state and the budgets: an acceptance or a cancellation stays
   preserved, and if **at least one endpoint is not exhausted at that check** the historical
   retry-or-fail decision runs instead. An intermediate reset alone is not enough, because a budget
   may have exhausted again before the recheck.
4. A failed or invalid reading is an `E_SDK_INTERNAL` fault; a valid reading at or after `deadlineAt`
   is the historical deadline with `lastCode: null`, which takes precedence.
5. Only when the same delivery is still `IN_FLIGHT` without acceptances, the clock reading is valid
   and before `deadlineAt`, and every endpoint is still exhausted, is the condition necessary and
   sufficient for `FAILED_NOT_ACCEPTED` with `lastCode: 'E_SDK_TRANSPORT_UNAVAILABLE'`, even with
   `maxAttempts` and deadline remaining.

**Socket ownership and the closing order.** In a factory client the SDK owns each socket from the factory
return, including while it is still connecting, and closes it through `close()` in every `readyState`; a
socket that never opened is closed like any other. The order is cancel first, then close, then await the
release confirmation for at most `L`, then dispose, with the reserve `R_clean` after `L` inside the same `P`
(`C-DLV` §3). The wait for a connection attempt to settle is bounded by the profile's
`connectTimeoutMs` in a factory client, which in the Tor profile reaches 120 000 ms, and by the
historical fixed 10 000 ms only in a client that uses the pool seam. A missing release confirmation by
the end of the reserve is recorded in the delivery diagnostics of the attempt and is never a public
event, a persisted record or a result code; the SDK disposes its own state regardless. The G3
containment guard runs immediately before every socket send, including a send that re-emits a stored
subscription when a connection opens, so a socket that opens after a freeze or a disposal emits no `REQ`.

The historical branch keeps its backoff past the deadline with `lastCode: null`. Acceptances already
obtained are preserved in both `receiptMode` values, and a positive outcome or
`RELAY_ACCEPTED_AWAITING_RECEIPT` is never converted into a transport error. Reopenings continue
through the factory with backoff after exhaustion, without a new `send` or `start`: a useful opening
before the decision point resets the budget and can serve a still-admitted delivery, and after that
point it does not resurrect a terminal delivery. No attempt is suspended and no terminal delivery is
resurrected. The client stays `RUNNING` and no new lifecycle event is emitted.


## 5. Parallel multi-relay publish and subscribe

### 5.1 One `RelayPool` per relay, replaced after loss

The delivery layer uses `RelayPool` from `styx-js/src/transport/nostr-transport.js`, unchanged, as interface §9 allows, and no other transport export. At any time it holds **at most one current `RelayPool` per configured relay**, each constructed with a one-element URL list (a relay has no current pool between the retirement of its pool and the preparation of the next one, §5.2), so that every publication, subscription, timeout and outcome is per relay and no relay's state can delay another's.

A relay's pool is never reconnected. After its connection is lost or its connection attempt fails, it is retired and replaced by a new pool (§5.2). `RelayPool` handles the close of a socket by deleting that URL's entry from its own connection map; replacing the pool confines a late close of an old socket to the retired pool, so it cannot remove a newer socket from the map that `dispose()` closes.

Each pool is prepared, before it connects, in this order: the SDK calls its `disconnectAll()`, which on a pool with no connection only clears the pool's own automatic-reconnect flag, so the pool never schedules a reconnection timer of its own; it calls `subscribe(subscriptionId, filter)` (§5.4; with `ports.receiveState`, the pool's own subscription id), with `since` on a replacement when that relay has a cursor (with `ports.receiveState`, also on a first pool with a loaded cursor), which `RelayPool` stores and sends when the connection opens; and it attaches one listener to the pool's `messages` emitter. The SDK never calls `reconnect()`, `addRelay()`, `removeRelay()` or `publishAndVerify()`, and never reads or writes a property whose name starts with `_`.

### 5.2 Connection, supervision and reconnection

- `start()` runs in this order: `storage.list()`, whose result is checked in this order: a value that is not an array is a malformed value (`E_SDK_STORAGE_FAILED`); then, before any shape check, an element that is a plain object and has a value outside a closed set of the interface in any closed slot it carries (its `state`, interface §6.1; its `receiptMode`, interface §4.1; its `lastCode`, which is `null` or a result code of interface §5.2; or the `outcome` of any `relayOutcomes` entry, interface §6.3) is `E_SDK_UNKNOWN_CODE` (interface §5.3), whatever its other fields; then an element that is not a plain object with exactly the field names of the record of §6.4 is a malformed value (`E_SDK_STORAGE_FAILED`); these checks run before the emptiness rule, synchronously, in two ordered passes over the listed array (first the closed slots of every element, then the shape of every element, each pass stopping at its first failure), which read each element and each `relayOutcomes` entry it carries a bounded number of times, so their cost grows linearly with the listed data: there is no paging and no length bound, because a bound would change the code returned for an out-of-set value beyond it, and a caller whose store lists many records pays that cost at each `start()` before the result; any other non-empty array is `E_SDK_STORAGE_NOT_EMPTY`; only an empty array lets `start()` continue; `identity.getPublicKey()` (anything other than a lowercase 64-hex string is `E_SDK_IDENTITY_FAILED`), cached for the client's lifetime; preparing one pool per relay (§5.1); the connection phase. Each port call is bounded by the port-call timeout.
- The connection phase calls `connectAll()` on every pool in parallel. A pool's connection attempt is in progress until its `connectAll()` promise settles; in the existing code it resolves with the number of relays connected and does not reject, and the SDK treats a resolution with `0` or a rejection alike as a failed connection of that relay, handled as below. The phase ends `perRelayTimeoutMs` after it begins, measured on the clock port with a host `setTimeout` backstop of the same delay; interface §4.2 requires it to end no later than that, and this document fixes the end at that bound, also when every attempt has settled earlier, so that `connectedRelays` is always counted at the same point. A pool counts as connected when its `healthCheck()` reports the relay connected. The phase end and `RelayPool`'s own timeout run on different clocks: the phase ends on the clock port (or its host backstop), which interface §8.4 lets advance independently of host time, while `RelayPool` settles each connection attempt with its own fixed 10 000 ms host timer. So a connection attempt can still be in progress when the phase ends, and the SDK keeps tracking it until its `connectAll()` promise settles (at most 10 000 ms of host time after it began, whatever the clock port does). Such a late connection never joins the completed phase: it does not count in `connectedRelays` and does not change the result of `start()`. If `start()` succeeded, the pool stays the relay's current pool; when its attempt settles connected, the relay is connected from then on and the supervision rules below apply; when it settles without a connection, the relay takes the replacement path below. If `start()` fails, the pool is disposed when its attempt has settled, as the next item states.
- `start()` succeeds when at least one pool is connected at the end of the phase, and on success it emits `CLIENT_STATE_CHANGED` with `RUNNING` and resolves at that moment, so `connectedRelays` is the number connected when it resolves (interface §4.2), counted at the phase end. If none is, `start()` returns `E_SDK_NO_RELAY_AVAILABLE`. The connection phase ends at `perRelayTimeoutMs` on the clock port, with its host backstop (interface §4.2); that bound is unaffected by the cleanup below. The cleanup that interface §4.2 requires before a failed `start()` resolves has its own host-time bound: before any failed `start()` resolves, it waits until every connection attempt it began has settled, because `RelayPool` exposes a socket only once it opens and the SDK cannot close a socket that is still connecting (`dispose()` would miss it, and it could open afterwards). `RelayPool` settles each attempt with its own fixed 10 000 ms host timer, and the attempts begin when the phase begins, so this wait ends no later than 10 000 ms of host time after the phase began, which is less than one per-relay timeout of host time (§3), whatever the clock port does. A failed `start()` therefore never waits longer than one per-relay timeout of host time on a relay that hangs (interface §4.2). It then calls `dispose()` on every pool, clears every timer and discards the cached public key, so no connection, subscription, timer or cached key survives and a later `start()` begins from scratch.
- While the client is `RUNNING`, the SDK reads every current pool's `healthCheck()` every relay supervision interval (1 000 ms, on the clock port) and whenever `publish` returns `0`. A pool that is not connected and has no connection attempt in progress is retired at once with `dispose()`. After the relay's k-th consecutive failed or lost connection, its new pool is prepared (§5.1) and connected with `connectAll()` after `delay(k, u)` of §4.3 (500 ms to 29 999 ms). If `random.nextUint32()` returns an invalid value here, that is `E_SDK_INTERNAL` for this reconnection delay (interface §8.4), but no item and no method result depends on it, so the code has no surface: no item changes state, the SDK uses the largest delay of that step, `base(k) − 1` ms, for this reconnection try, and draws again for the next one. A successful connection resets k. Connection tries are not outbound items and have no attempt count; they stop at `shutdown()`. Reconnection is best effort and makes no claim when the clock port's timers do not fire.
- **Host timers in the Tor profile.** In the Tor profile the ordinary supervision read of this section
  and the due reconnection callback of the paragraph above carry a host `setTimeout` backstop of the
  same delay, exactly as the deadline, the attempt timeout and the connection phase already do, so an
  injected clock that accepts a timer and never executes it cannot hold them open and one useful
  reopening still happens. The scope of this backstop is deliberately limited to those two steps:
  the catch-up re-request of §5.4, the periodic receive-state pass and the redelivery pass of §7.4 remain
  clock-port only, as §3 and §4.5 fix them, and the receipt drain of §7.2 already carries its own host
  timer from §3. The direct profile keeps its existing clock-port-only behaviour and its existing
  nominal intervals, which this paragraph does not change. A late stale backstop never opens a duplicate
  pool: it acts only if the relay is still awaiting that reconnection. The nominal supervision interval
  remains 1 000 ms and the catch-up interval remains 10 000 ms; a blocked event loop or a suspended
  process can still delay any of them, so the nominal period is not an absolute bound on the reaction
  time.

### 5.3 Publish and per-relay outcomes

- For each attempt and each relay, the SDK sets that relay's outcome to `PENDING`, unless it is already `ACCEPTED` for this item, and calls `publish(event)` on that relay's current pool, if it has one. `publish` returns `0` when the pool has no open connection; a relay with no current pool is handled as if `publish` had returned `0`, without a call. Then:
  - the relay stays `PENDING`, whatever the reason (a stalled WebSocket handshake, a refused connection, a lost connection waiting for its replacement, or a connection attempt that settled before `start()` ended). `RelayPool` reports a refused connection and its own 10 000 ms timeout of a stalled handshake alike, as a resolution of `connectAll()` with `0`, so the SDK cannot tell a hung relay from an unreachable one before publication and treats both as hanging;
  - if a connection to that relay opens before the attempt timeout, the relay is still `PENDING` in this attempt, the client is still `RUNNING`, the item is still `IN_FLIGHT` in this same attempt and its deadline has not passed, the SDK calls `publish(event)` on it once and the outcome follows the rules below; otherwise it publishes nothing on it;
  - a relay still `PENDING` at the attempt timeout becomes `TIMED_OUT`, as for any relay that hangs (interface §6.3).
- `UNREACHABLE` is set only for a relay on which `publish` returned `1` in this attempt and whose connection was then lost (its pool's `healthCheck()` no longer reports it connected, read at the next relay supervision interval or `publish` of §5.2) before any matching `OK` frame. A relay that keeps its connection open and never answers is `TIMED_OUT`, never `UNREACHABLE`. A relay that is `UNREACHABLE` in an attempt stays so for that attempt, and the SDK does not publish on its replacement connection until the next attempt, which publishes the same event again.
- Otherwise the relay's outcome is set by the first matching NIP-01 `OK` frame from that relay's current pool: `["OK", <event id>, true, <string>]` sets `ACCEPTED` (a message starting `duplicate:` counts, since the relay holds the same event); `["OK", <event id>, false, <string>]` sets `REJECTED`. Only an `OK` frame of exactly four elements whose third is a boolean and whose fourth is a string can match; an `OK` frame of any other length, or whose third or fourth element has another type, is ignored like any other non-matching `OK` frame and leaves the relay `PENDING`. A frame matches when its event id is the item's event id and that relay is `PENDING` in the item's latest attempt; any other `OK` frame is ignored. Because every attempt publishes the identical event, an `OK` frame cannot be attributed to a particular attempt: an answer to an earlier attempt that arrives while the relay is `PENDING` in a later attempt counts for the later attempt, which is sound because it concerns the same event. This includes a late `OK false`: `REJECTED` in a later attempt means that the relay refused these exact bytes at least once, not necessarily in that attempt; it never produces an acceptance, and the item can still be accepted by another relay or a later attempt. At the attempt timeout, every relay still `PENDING` in that attempt becomes `TIMED_OUT`.
- Every relay's outcome settles at its own answer or at the attempt timeout, whichever comes first. A relay that hangs, never answers or accepts the socket but never responds is `TIMED_OUT` at the attempt timeout and never delays the outcome of any other relay, the acceptance of the item, or any other item.
- `ACCEPTED` is sticky for an item: once a relay accepted it, later attempts do not reset or republish to that relay, but no later attempt can happen anyway (§4.3).
- `relayOutcomes` in a snapshot holds, per configured relay in `config.relays` order, the outcome of the latest attempt for that relay. Every entry is `PENDING` at admission. The entries of an attempt keep settling by the rules above until its attempt timeout fires; once the item is `FAILED_NOT_ACCEPTED` or `CANCELLED`, `OK` frames for it are ignored and the only remaining change is `PENDING` → `TIMED_OUT` at the attempt timeout, so such an item never shows a relay `ACCEPTED` that it did not record before its terminal state (interface §6.1 defines `FAILED_NOT_ACCEPTED` as reached before any relay acknowledgement); in the other terminal states except `LOST_ON_SHUTDOWN` (a success state or `FAILED_NO_RECEIPT`) an acceptance was already recorded, and `OK` frames keep settling the other relays' entries until the attempt timeout, so a hung relay is always reported as `TIMED_OUT` after its per-relay timeout (interface §6.3); then they stay unchanged. Each `getDelivery` call returns a fresh frozen snapshot, and a snapshot already returned never changes; this settling is the only difference that later snapshots of a terminal item can show, and it never changes `state`, `terminal` or `lastCode`. An item that becomes terminal before its first publication phase begins, so that no attempt timeout was ever armed for it (a first-attempt signing failure, a deadline, `cancel` or fault reached before the first publication phase, or a residual item after a failed `put` and a failed cleanup), keeps every entry `PENDING`, which then means only that its publication never began. Once a publication phase has begun, its attempt timeout stays armed whatever `publish` returned (a `publish` that returns `0` sends nothing but still leaves the relay `PENDING`), and the entries still `PENDING` become `TIMED_OUT` when it elapses, also if the item became terminal meanwhile. Apart from that case, the single exception is `shutdown()`, which interface §4.2 requires to clear every timer: it freezes every relay outcome synchronously at the call (§4.6 step 1), and entries of an attempt still in progress at the call keep `PENDING`. That relay's per-relay timeout has then not elapsed while the client ran, so interface §6.3 (`TIMED_OUT` after the per-relay timeout) has not yet applied to it; `PENDING` means only that the client stopped first. This is not a change to interface §6.3: that rule applies once a relay's per-relay timeout has elapsed, which did not happen while the client ran, and the timer clearing that interface §4.2 requires at `shutdown()` makes any later settling impossible. The snapshot is immutable from then on.
- Relay outcomes never change an item's state except the first `ACCEPTED` of an item in `IN_FLIGHT`, as §4.3 states.
- An `OK` frame that arrives after its relay's outcome for the latest attempt has settled (for example after `TIMED_OUT`) is ignored. A relay acknowledgement counts only when the SDK records it; an ignored late acknowledgement is not recorded. The next attempt, if any, republishes the same event, and a relay that already holds it may answer again (`duplicate:` counts as `ACCEPTED`) or not, in which case §5.3 applies as to any publication. If no attempt follows, the item can end in `FAILED_NOT_ACCEPTED`, which interface §6.1 defines as not meaning that no relay received the bytes.
**Fail-closed obligations and the send guard (Tor profile, and the direct profile with a factory).**
A relay socket is created only through the factory of interface §4.4, and the obligation table is
binding point by point:

| Point | Obligation |
| --- | --- |
| First delivery socket and the independent invitation set | the factory only, with the identical profile and rules |
| Replacement, backoff and orphan handling | the factory is propagated to every pool; a refusal is handled during the connection phase and not only at pool creation |
| Pool reconnection | disabled for an injected socket for its entire lifetime; the relay set is the only reconnection level and no retry happens inside the initial phase |
| Receive state and catch-up | no networking beyond the relay-set subscriptions |
| Freeze and dispose | the cancellation and outcome registrations are attached before the factory is called and are retained after detach or retirement; the order is cancel, close, await the release confirmation or `L`, dispose |
| Last publication | the G3 containment guard runs immediately before every socket `send`, after any external access to `readyState` or to `send`, including the drain |

Freeze and dispose emit no `REQ`. An orderly shutdown preserves useful sockets while draining the
receipts G3 allows, and cancels attempts in progress instead of closing useful connections
indiscriminately. The guard covers every socket send, including a subscription `REQ`, a
re-subscription request, a request re-emitted from a stored subscription when a connection opens, and
the receipt drain; the conforming tests count explicitly zero `REQ` frames after a freeze or a
disposal. The drain is never suppressed while G3 permits it. A positive retry reuses only the
complete event already in memory, byte-identically, under the existing attempt and expiry checks, and
never re-encrypts, re-signs, re-nonces, re-timestamps or re-receipts. A live session that is not
contained may still open in order to receive.

Environment proxy variables (`ALL_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`), redirects, discovery, NIP-05,
electronic mail, WebRTC and push are forbidden as fallbacks, and no library may choose another
constructor when a dependency is missing. When the factory is absent, refuses or fails, the covered
path takes no other route.

**Cause channel, endpoint outcome and aggregation (factory clients).** For a factory client the
transport cause is a typed property of the socket's `onerror` and `onclose` event, not a string
inferred from a message: its closed set is `PROXY_UNREACHABLE`, `PROXY_REFUSED`,
`TARGET_UNREACHABLE`, `TLS_FAILED`, `UPGRADE_REFUSED` and `CANCELLED`. `PROXY_UNREACHABLE`,
`PROXY_REFUSED` and `TLS_FAILED` are transport-class; `TARGET_UNREACHABLE` and `UPGRADE_REFUSED` are
relay-class and consume no transport budget; an absent or unknown cause before `onopen` is
relay-class and neutral, as §4.3 states. Precedence is local cancellation, then an explicit cause,
then the timeout. A caller-requested `CANCELLED` produces no outcome and no consumption, and the
cleanup `close()` never overwrites a cause already recorded. `TLS_FAILED` exists only on a `wss`
endpoint, and an upgrade refusal after the tunnel is not a broken proxy.

Three hops preserve the cause: event to pool, pool to relay set to client, and relay set to the
outbox. The relay set reports each endpoint's result through the internal callback
`onEndpointOutcome(endpoint, relayOutcome, transportOutcome)`, invoked before the set is disposed,
including when zero relays connected; the historical connection callbacks are not sufficient and
the public `start()` result is unchanged at exactly `{ connectedRelays }`. `transportOutcome` is the
separate field of interface §4.4 and never appears in a public event or in the persisted record.

Aggregation is order-independent. For `start()` and for an invitation operation, the result is
`E_SDK_TRANSPORT_UNAVAILABLE` only when zero relays connected **and** every endpoint failed for
transport; a mixed outcome, whatever the callback order, is the historical
`E_SDK_NO_RELAY_AVAILABLE`; at least one connected relay is a successful start. `connectedRelays` is
the immutable snapshot at the end of the initial phase, and an endpoint still connecting at that
moment is not a transport failure: if its set survives, a late initial opening is usable without
changing the result already returned. This initial aggregation is distinct from the delivery-attempt
settlement of §4.7, which concerns attempts started in operation.


### 5.4 Subscribe

`start()` registers one subscription on every pool before it connects (§5.1), so `RelayPool` sends the `REQ` when each connection opens, including on replacement pools. Without `ports.receiveState` it uses one `subscriptionId` per client (the letter `s` followed by 32 lowercase hexadecimal digits from `randomBytes`); with it, each pool has its own id (below). The filter is `{ "kinds": [4741, 4742], "#p": [<own public key>] }`. Without `ports.receiveState` the first subscription of a relay has no `since`; no subscription has a `limit`: a relay may replay events stored before this client started, including from earlier process lifetimes. That replay is a possibility, not a guarantee, and §8 treats it as a duplicate source. Frames from each pool are handled independently as they arrive; no relay waits for another. A frame that is not a JSON array, is not `EVENT`, `OK`, `EOSE`, `NOTICE` or `CLOSED`, or, for an `EVENT`, `EOSE` or `CLOSED` frame, names another subscription is ignored; `OK` frames are matched by event id (§5.3).

For each relay index in `config.relays`, surviving pool replacement, the client keeps `syncedUntil` in local-clock seconds. Without `ports.receiveState` the cursor rules of this paragraph apply; with it, the durable cursor rules below replace them. Each issued initial, replacement or repeated subscription records `floor(clock.now() / 1000)` as outstanding; an invalid clock reading (interface §8.4) records nothing. An `EOSE` naming this subscription from the relay's current pool advances the cursor to the earliest outstanding issue time if later than its current value, then clears that relay's outstanding times. Without an outstanding request it does nothing. No field of an `EVENT` frame is read for the cursor. Without an `EOSE` there is no cursor. A relay's `since` is `max(0, syncedUntil - 120)` when a cursor exists, otherwise absent.

While `RUNNING`, every catch-up interval the client re-issues this same subscription id (with `ports.receiveState`, the current pool's id) and base filter to each relay whose current pool's `healthCheck()` reports connected, adding `since` when present and omitting it otherwise. Thus a lost initial `REQ` or `EOSE` does not stop recovery. Each re-request records its issue time. A prepared replacement already uses that relay's current `since`, if present, on its first `REQ`. Re-requests pass through unchanged inbound validation and the 4 096-id duplicate window (§7.1, §8; with `ports.receiveState`, the durable `seen` set for kind 4741). Catch-up is inert from synchronous shutdown step (1), never re-requests during the receipt drain, and its handle is cleared in step (4) after the `LOST_ON_SHUTDOWN` events.

S7 adds the synchronous option `subscriptionSince(relayIndex)` to the relay set: it is called whenever a pool is prepared, notifying the request issue, and its non-negative safe-integer return adds `since`; every other return or throw uses the base filter. The synchronous member `resubscribe(relayIndex, since)` never throws: only for a connected current pool it issues `subscribe(subscriptionId, { ...filter, since })` for a non-negative safe integer, the base filter for `null`, and otherwise nothing. Its connected request gives the same synchronous issue notice, and that notice's return decides the filter actually sent, exactly as at pool preparation: a non-negative safe-integer return adds `since`, every other return or throw sends the base filter. The explicit `since` decides the filter only for a relay set without the option; the client always passes the option, so every periodic re-request carries the `since` that this section's rule (with `ports.receiveState`, the rules below, including the clock-skew rule) gives at its own issue. After `freeze()` or `dispose()` it does nothing.

**With `ports.receiveState`** (interface §8.5) the following replaces the cursor rules above; the catch-up timer, the re-request rule and S7 are unchanged.

- *Subscription ids.* The unchanged `RelayPool` exposes no `CLOSE`, so the catch-up generation is per pool: every pool of a relay, the first and each replacement, gets a fresh id `<base>.<n>`, where `<base>` is the client's `s`-prefixed id above and `n` counts from 1 the pools prepared for that relay in this client run. That id is used for the pool's first `REQ`, every re-request on it and the matching of its inbound `EVENT`, `EOSE` and `CLOSED` frames; a late `EOSE` or frame carrying another id has no effect. The relay set reads it through the option S8 `subscriptionIdFor(relayIndex)`, called when a pool is prepared, before its issue notice; a throw or a return that is not a non-empty string of at most 64 characters keeps `<base>`. The option `onRelayConnected(relayIndex)` is called when a pool's connection attempt settles connected; its throw is ignored.
- *Issue and `since`.* Each issue notice (initial, replacement or periodic) records the issue time `floor(clock.now() / 1000)` as outstanding on the current pool; an invalid clock reading records nothing and the request has no `since`. A cursor, loaded or committed in this run, with `syncedUntil > floor(clock.now() / 1000)` at an issue is treated as absent from then on: the request has no `since`, the value is not reused, the next complete barrier replaces it even when lower, and `RECEIVE_STATE_CLOCK_SKEW` is emitted once per relay per run. Otherwise `since = max(0, syncedUntil − 120)`, also on the first `REQ` of the first pool; no cursor is derived from `created_at` or any other `EVENT` field. The rule decides the filter actually sent, including the explicit `since` passed to S7 `resubscribe`. A local clock running ahead while requests are issued remains a limit: the cursor it produces is corrected at the first request issued after the clock returns.
- *Barrier.* Every inbound `EVENT` frame is counted per relay **before** the volatile queue of §7.1, including live frames after `EOSE`. Each counted frame is later accounted as staged, durably seen, invalid, a receipt, or not admitted because `isKnownSender` returned `false`, or as a failure: a queue drop, a failed or timed-out `isKnownSender`, a failed or uncertain `stage`, a refused or uncertain `commit`, an admission refused at a quota, or a frame received while the receive state is paused or frozen. A failure tied to a known event id is cleared only once that id has later been accounted as staged, durably seen or not admitted, or its entry committed or its uncertain commit resolved; an invalid copy does not clear it (precision of #556 §9: an invalid copy carrying the id does not show that the authentic event with that id is invalid, so the failure holds until a valid copy is accounted or the run ends); a failure whose event cannot be identified blocks cursor commits for that relay for the rest of the client run. At most 4 096 distinct failed event ids are kept per relay (§3): a failure that would add a 4 097th clears the kept ids and, like a failure whose event cannot be identified, blocks cursor commits for that relay for the rest of the client run, whatever is accounted later. A later `EOSE` or clean pool never clears a failure by itself.
- *Commit.* An `EOSE` of the current pool's id may commit at most the earliest issue time among that pool's outstanding requests (re-requests on one pool share its id), then clears them. Only that earliest request is kept, the first of equal issue times: an issue notice whose time is earlier replaces it and any other records nothing, so a relay that never sends `EOSE` does not grow the record; the commit waits until every frame of that relay counted before the `EOSE` has been accounted, and is written with `commitCursor({ relay, generation: n, syncedUntil })` only when no barrier failure remains for the relay, the receive state is normal, the value exceeds the stored cursor (or that cursor is skewed), and the invitation rule allows it. From the start of `invite` or `acceptInvite` until it ends, and for every request issued before it ended, no delivery cursor is committed; after it ends only a request issued later, whose `since` comes from the cursor committed before the operation, can commit. A failed or uncertain `commitCursor` freezes the receive state (interface §8.5). Relays no longer configured are ignored and new relays start without a cursor; a restart retries from the last committed cursor, and an event lost before `stage` remains relay-dependent.

### 5.5 Closing

At `shutdown()` and before a failed `start()` resolves, the SDK waits until every connection attempt of every current pool has settled (at most `RelayPool`'s fixed 10 000 ms connection timeout, enforced by its host timer and shorter than the minimum `perRelayTimeoutMs`; a `shutdown()` that interrupts a `start()` waits for that `start()` first, and the two waits overlap because they concern the same connection attempts), then calls `dispose()` on every current pool; retired pools were disposed when they were retired. `dispose()` calls `close()` on the pool's socket, drops the pool's reference to it and removes its listeners.

In this document a relay connection is closed when the SDK has started the WebSocket closing handshake on it with `close()`, holds no reference to it, and can neither send on it nor receive from it. This is the strongest closure that the unchanged `RelayPool` lets the SDK establish, since `RelayPool` exposes no socket and no close-completion signal. The closing handshake then completes in the WebSocket implementation, which bounds it on its own (the `ws` implementation, for example, destroys the underlying socket after its fixed closing timeout when a relay does not answer the handshake). No claim is made about the time the handshake takes. Because each pool's automatic reconnection was cleared before it connected (§5.1), no pool opens a new connection afterwards. `shutdown()` therefore resolves within the host time of the `start()` or `send` calls already in progress (each bounded as §5.2 and §4.2 state; a `send` in progress takes at most two port-call timeouts, for its `put` and the one `remove`, for its `seal`, or for the one `remove` after a failed `seal`), plus the step-(4) wait for port calls in progress and the parallel `LOST_ON_SHUTDOWN` writes (one port-call timeout each), plus 10 000 ms for connection attempts to settle; in total at most four port-call timeouts plus 10 000 ms of host time beyond a `start()` in progress, plus one receipt drain bound (§3).

Invitation operations each own a relay set, subscription id and phase; they never touch delivery subscriptions or catch-up cursors. Connection follows §5.2. Invite fetch uses `{ kinds: [4743], authors: [invitee] }` until every connected relay sends EOSE or one `perRelayTimeoutMs` elapses; it chooses newest valid `created_at`, lowest id on ties. The connected relays are identified, not counted: they are exactly the relays counted in the operation's own `connectedRelays` at the end of its connection phase (§5.2), and the wait ends early only once each of them has sent an `EOSE` naming the operation's subscription. An `EOSE` from a relay outside that set (one whose connection was lost before the phase end, or whose connection opened only after it) never ends the wait, while a KeyPackage it sends within the wait is still a candidate. The relay set reports that set through the synchronous option S9 `onPhaseConnected(relayIndices)`: it is called once at the end of a successful connection phase, before `start()` resolves and at the same point where `connectedRelays` is counted, with a frozen ascending array of exactly the counted relay indices; it is not called when no relay is connected at the phase end, and its throw is ignored. An invitation operation whose relay set reports a set that is not an ascending array of `config.relays` indices with exactly `connectedRelays` elements ends with `E_SDK_INTERNAL`. A connected relay that sends neither a KeyPackage nor EOSE within that wait does not contribute, nor does an answer that arrives after it: the choice is the newest valid KeyPackage among the answers received within the wait, not a claim that it is the newest one the invitee published. Accept uses `{ kinds: [1059], '#p': [own public key] }` and the explicit inviter. Publication follows §5.3 first acceptance/attempt-timeout, with frozen ascending accepting indices and no delivery item or receipt: it ends as soon as any relay's outcome is `ACCEPTED`, or at the attempt timeout, whichever comes first, and never waits for the other relays once one has accepted. `acceptedRelays` holds the indices whose outcome is `ACCEPTED` when it ends (at least one; one relay's acceptance is enough), so a relay that accepts after that point is not listed; a publication with no `ACCEPTED` outcome at the attempt timeout, or once every relay has settled without one, is `E_SDK_PUBLISH_NOT_ACCEPTED`. The event was already handed to every connected relay when the publication began; ending early disposes the operation's relay set as before (invocation disposal precedes its result). Every phase wait has the same-delay host timer; accept's admission deadline has a `deadlineMs + 1000` host backstop checked before join. Invocation disposal precedes its result. The §5.5 shutdown host bound increases by at most one `perRelayTimeoutMs` and one port-call timeout for invitation connection/port work; the scopes and waits overlap, not serialized per invitation.

## 6. SDK-internal on-wire and record structures (non-normative)

Everything in this section is SDK-internal, experimental and tied to `SDK_WIRE_VERSION` = `styx-m3-sdk/0.3.0-experimental`, independently of interface 0.4.0. Every `v` tag in §6.2, §6.3, §6.5 and §6.6 uses only that wire constant; the 13/1059 layers remain unchanged. It is not a Styx protocol semantic, not a Nostr standard and not a persisted format; a later version may change it without migration. It uses the event shape that Nostr relays already accept, as the existing transport code does, and selects no new semantic.

### 6.1 Event shape and id

Every structure is a NIP-01-shaped event object with exactly the keys `id`, `pubkey`, `created_at`, `kind`, `tags`, `content`, `sig`, where:

- `pubkey` is the signer's lowercase 64-hex public key from `identity.getPublicKey()`;
- `created_at` is `floor(clock.now() / 1000)` at signing. Interface §8.4 allows any finite clock value; when that value is negative or `floor(clock.now() / 1000)` is not a safe integer, the structure cannot be built: for a message event the item moves to `FAILED_NOT_ACCEPTED` with `lastCode: 'E_SDK_INTERNAL'` (§4.5), and for a receipt no receipt is sent. The clock domain is not narrowed; only such structures are not built;
- `id` is the lowercase hex of `sha256(utf8Encode(JSON.stringify([0, pubkey, created_at, kind, tags, content])))`;
- `sig` is the lowercase hex of the 64-byte value returned by `identity.sign({ digest })` with `digest` = the 32 bytes of `id`. Inbound structures are accepted only if BIP-340 `schnorr.verify(hexToBytes(sig), hexToBytes(id), hexToBytes(pubkey))` succeeds (§7.1).

### 6.2 Message event (kind 4741)

| Field | Value |
| --- | --- |
| `kind` | `4741` |
| `tags` | exactly, in this order: `["p", <recipient>]`, `["v", "styx-m3-sdk/0.3.0-experimental"]`, `["n", <32 lowercase hex digits from randomBytes(16)>]`, and, only in `RECIPIENT_RECEIPT` mode, `["r", "1"]` as a fourth tag |
| `content` | `bytesToBase64(ciphertext)`, where `ciphertext` is the non-empty `seal` result |

The `n` tag makes two items distinct events even when they have identical recipient, ciphertext and `created_at` second. The SDK keeps every event id it assigned in the client; if a newly built id equals one of them, it draws a new `n` tag, at most three times, and then moves the item to `FAILED_NOT_ACCEPTED` with `lastCode: 'E_SDK_INTERNAL'`. No two items of a client share an event id. The event id is the message identifier for receipts and duplicate handling. The `r` tag asks the recipient for a receipt.

### 6.3 Receipt event (kind 4742)

| Field | Value |
| --- | --- |
| `pubkey` | the recipient's public key (the receipt's signer) |
| `kind` | `4742` |
| `tags` | exactly, in this order: `["p", <original sender pubkey>]`, `["e", <original message event id>]`, `["v", "styx-m3-sdk/0.3.0-experimental"]`, `["n", <32 lowercase hex digits from randomBytes(16)>]` |
| `content` | the empty string |

A receipt carries no payload, plaintext, ciphertext or reading claim.

### 6.4 Item record

The record that the SDK hands to the storage port (`put`, `update`; `remove` receives only the `deliveryId` string, interface §8.1) is a frozen plain object with exactly the fields `deliveryId`, `recipient`, `receiptMode`, `state`, `attempts`, `createdAt`, `deadlineAt`, `lastCode`, `relayOutcomes`, `ciphertext` (`null` in the record that `put` stores at admission, which precedes the seal; then a copy of the sealed bytes; `null` again once the item is terminal) and `event` (`null` until the first attempt signs it, then the signed event of §6.2; `null` again once the item is terminal). The record that `put` stores carries the pre-write reading of §4.2 step 3 as `createdAt` and `deadlineAt`; every later record carries those of the item. The record is opaque to the port and is not a persisted format. The SDK calls `list` only in `start()` (the emptiness check), `put` once at admission, before the seal, `update` after every recorded transition (the `LOST_ON_SHUTDOWN` transitions, recorded at the `shutdown()` call, are written in its step (4)) and for a `cancel` (§4.6), and `remove` only to undo a failed admission, once and, after a `put` that outlived its port-call timeout, once more when that `put` has settled (§4.2); it does not call `get` in this version. Writes for one item are issued in the order its transitions are recorded, except the `cancel` write.

### 6.5 KeyPackage event (kind 4743)

Seven event keys of §6.1; inviter fetch requires the named invitee's `pubkey`. Tags are exactly, in order, `["v", "styx-m3-sdk/0.3.0-experimental"]`, `["expiration", <created_at + 3600 as decimal>]`. Content is canonical standard base64 of 1–65 536 KeyPackage bytes. Expiration is checked with `clock.now()`, and with the same reading a KeyPackage whose `created_at` is more than 600 seconds after `floor(clock.now() / 1000)` is not a valid candidate, so a package dated more than 600 seconds ahead never outranks a current one. The publisher calls `createKeyPackage`, computes the event id, obtains `identity.sign`, publishes and remembers the id, with its expiration, only after acceptance; no secret key crosses the SDK boundary. A Welcome that refers to such an id is acceptable only while `clock.now()` is before that expiration × 1000, read as §7.1 states; an expired own KeyPackage is never joined.

### 6.6 Welcome rumor (kind 4744)

Unsigned closed object with exactly `pubkey` (inviter), non-negative safe integer `created_at`, `kind` 4744, `tags`, `content`. Tags are exactly, in order, `["e", <chosen KeyPackage event id>]`, `["v", "styx-m3-sdk/0.3.0-experimental"]`; there is no `relays` tag. Content is JSON of exactly `welcome` and `ratchetTree`, each canonical standard base64 of 1–262 144 bytes. `startSession({ peer: invitee, keyPackage })` supplies those bytes; the SDK delegates `giftWrap({ rumor, recipient: invitee })` and publishes its returned event unchanged.

### 6.7 Gift wrap (kind 1059)

Seven event keys of §6.1, kind 1059, exact tags `[["p", <invitee>]]`, content at most 1 048 576 characters. Before publication only shape/kind/tags/size are checked; malformed output is `E_SDK_IDENTITY_FAILED`, with no publication, and there is no outbound signature self-check. The identity port owns kind-13 sealing, fresh wrap key, NIP-44 v2 and unwrap authenticity. Cleartext signed test layers do not encrypt.


## 7. Receipts and acknowledgements

### 7.1 Inbound processing

Inbound `EVENT` frames for the client's subscription are validated one at a time in local arrival order across relays. Raw queued frames, validation in progress and validated ciphertext messages waiting for an audience share one 1 024-entry bound, plus the single active open/delivery unit. The same entries share a retained-cost bound. When a frame is queued, its cost is computed once from the decoded frame array, before any validation: every value visited costs 16; a string adds 2 per character; an array adds 8 per index from 0 to `length − 1` and visits each element held as an own data property; any other object adds, per own key (strings and symbols), 8 plus 2 per character of a string key, and visits each value held as an own data property; an accessor property is counted but never read, and a function is not visited. The walk stops as soon as the cost exceeds the frame maximum, so its work is bounded whatever the shape; a read that throws counts as exceeding it. A frame whose cost exceeds 1 048 576 (§3) cannot carry a valid event and is not retained: a marker of cost 16 takes its place in the queue, and at the marker's turn `INBOUND_DISCARDED` with `E_SDK_INBOUND_INVALID` is emitted as for a step-1 failure; with `ports.receiveState` the frame is accounted for the barrier of §5.4 as soon as its marker is queued, as invalid when its event alone exceeds the frame maximum and otherwise (only the frame's other elements do) as a failure. A frame, or a marker, whose cost would carry the summed cost of the queued frames and markers, the frame in validation and the waiting messages past 16 777 216 (§3) is dropped as at a full count bound. A frame's charge is released when it is discarded, found a duplicate, processed as a receipt or handed to the admission of §7.4, or, for a waiting message, when its open starts; shutdown() releases every charge. The units are conservative, not a measurement of memory: the largest valid message frame (349 528 characters of `content`, the `r` tag and a 64-character subscription id) costs 700 584, so 23 such frames fit together, and every valid event stays below the frame maximum. With no listener, validation and receipt acknowledgement continue while messages wait separately as ciphertext; a new registration wakes that waiting queue. When either bound is full the new frame is dropped before validation, opening or processed-id insertion; a subsequent relay replay may be admitted after space frees. Waiting duplicate ids consume one validated entry. No bound is placed on the transport's earlier JSON decoding, whose peak memory the cost bounds do not limit. Floods may still drop receipts or other relays' messages; there is no completeness or relay-retention claim. Each queued frame's event is validated in this order, and the first failure emits `INBOUND_DISCARDED` with `E_SDK_INBOUND_INVALID` (interface §4.3, §5.2):

1. a plain object whose own keys, enumerable or not and symbols included, are exactly the seven keys of §6.1, each enumerable, where `id` is 64 and `sig` is 128 lowercase hexadecimal digits, `pubkey` is 64 lowercase hexadecimal digits, `created_at` is a non-negative safe integer, `kind` is a safe integer, `tags` is an array of at most four arrays of at most two strings each, and `content` is a string of at most 349 528 characters (§3); a longer tag list or tag fails at step 3 in any case, and the bound only refuses it before its further elements are read;
2. `kind` is `4741` or `4742`;
3. the tags are exactly the closed tag list of §6.2 or §6.3 for that kind, with every value in the form given there: a kind-4741 event is valid with exactly its three fixed tags, or with exactly those three followed by `["r", "1"]` as the fourth tag, and any other `r` value, position or count is `E_SDK_INBOUND_INVALID`; the `p` tag equals the client's own public key; the `v` tag equals `SDK_WIRE_VERSION` (any other wire version is not interpreted, interface §3); for kind `4742` the `e` tag is 64 lowercase hexadecimal digits and `content` is the empty string;
4. `id` equals the recomputed id of §6.1;
5. `schnorr.verify(hexToBytes(sig), hexToBytes(id), hexToBytes(pubkey))` succeeds.

Then the duplicate check of §8 runs; a duplicate is dropped without an event. A frame dropped because the pending bound is full, a duplicate, and a valid receipt that matches no item (§7.3) are not structures that failed parsing, version, signature or `open`, so they emit nothing (interface §4.3 requires `INBOUND_DISCARDED` only for those failures). Inbound delivery carries no guarantee; a relay may deliver a dropped event again.

With `ports.receiveState` (§7.4), every `EVENT` frame is also counted for the cursor barrier of §5.4 before it enters the queue, and a frame the queue does not take is a barrier failure. A kind-4741 event that passed steps 1 to 5 does not wait for an audience and does not use the duplicate window: it goes to the admission of §7.4 in arrival order, so the 1 024-entry bound and the cost bound count raw and in-validation frames only. Kind 4742 keeps the path of this section and §7.3 unchanged.

These delivery-discard rules apply only to the delivery subscription. Invitation candidates are checked independently, fail closed and emit no `INBOUND_DISCARDED`, including other interface versions. KeyPackage checks run shape → kind → exact tags/version → size → expiration and future bound (§6.5) → recomputed id → signature, requiring the named invitee. Wrap checks run shape/kind/exact p/size → id → signature before unwrapping. Each invitation operation keeps at most 1 024 candidate events not yet examined; an `EVENT` frame that arrives while that bound is full is dropped and is not recovered by the operation, and examined candidates are not retained. An acceptance unwraps each pair of wrap `pubkey` and `content` at most once while that pair is remembered: after the shape/kind/exact p/size checks, a candidate whose pair is remembered (the same wrap again, or a copy re-signed under the same wrap key) is ignored without an unwrap; a pair is remembered, as the SHA-256 digest of `JSON.stringify([pubkey, content])`, only after its candidate passed the id and signature checks, and only the 4 096 most recent digests of the acceptance are kept, first in, first out, so a pair evicted from that window may be unwrapped again. A different wrap key never suppresses a candidate. Unwrap throw/reject/timeout/malformed/out-of-set data is ignored; the rumor must have §6.6 exact keys, kind, e/version/tags and sizes, with both `sealSigner` and rumor `pubkey` equal to the explicit inviter. Wrong/third-party candidates are ignored and waiting continues until the deadline. Immediately before `joinSession`, one `clock.now()` reading checks both the admission deadline and the expiration of the own KeyPackage that the rumor's `e` tag names (§6.5): a candidate read at or after either is ignored without a join, and waiting continues until the deadline (`E_SDK_INVITE_TIMEOUT`). The first passing candidate calls bounded `joinSession`; false/failed/malformed join is `E_SDK_SESSION_FAILED` and ends the operation, also when a later candidate of the same inviter would have been usable: the session port does not tell whether a failed join consumed caller state, so no further candidate is tried. No rollback: caller state may be consumed, and restarting needs fresh state on both sides.

### 7.2 Message events

This section applies without `ports.receiveState`. With it, listener gating, opening and receipts of kind-4741 events follow §7.4: no ciphertext waits for a listener, opening and committing do not need an audience, and a receipt is owed only after a reserved listener was invoked with the committed entry.

A valid kind-4741 event waits as validated ciphertext when no listener can be reserved (interface §7). Its `content` is decoded only when the SDK can reserve an audience, immediately before `session.open({ sender: pubkey, ciphertext })`; a decoding failure or empty result is `E_SDK_INBOUND_INVALID`. Open is bounded by the port-call timeout; failure/malformed plaintext produces the existing discard code, subject to §4.5. A successful plaintext is dispatched to the reserved audience with a fresh per-listener copy and the event's id as `eventId`; no plaintext backlog is introduced. All such admitted messages preserve local arrival order, independent of passing receipts.

If the event carries the `r` tag, the SDK then publishes one receipt (§6.3) for it: it signs the receipt through `identity.sign` (bounded by the port-call timeout; a return other than a 64-byte `Uint8Array` means no receipt) and calls `publish` once on every connected current pool. Signing and publishing a receipt run beside the inbound queue: once the listener was invoked, the validation and acknowledgement of later frames do not wait for that signature, so a slow signing port never delays the processing of a receipt that has already arrived. The next admitted open still starts only after that receipt was published or abandoned, so there is still one open/delivery unit at a time and the message order is unchanged. Each signing call stays bounded by the port-call timeout. A receipt is sent at most once per message event id while that id is in the duplicate window. Receipt publication is best effort: no retry, no outcome tracking, no event to the recipient's caller. A signing failure or an unconnected relay means no receipt; the sender then reports `FAILED_NO_RECEIPT` at its deadline, which interface §6.1 defines as not meaning that the recipient did not receive the message.

A receipt becomes owed only after the SDK has actually called at least one reserved application listener with the valid message. Neither validation, ciphertext admission nor a successful open alone is sufficient. At synchronous shutdown, unopened ciphertext is dropped and no new open begins. The single reserved open/delivery already in flight may finish and create its receipt obligation after invocation, within the unchanged receipt drain bound measured from shutdown; no new receipt metadata clock read starts after stop. The clock reading for that receipt is captured before open. Existing owed receipts may start/continue signing and publish once through S6 within that same bound. A failed/timed-out/malformed signature abandons the receipt; an out-of-set result emits the existing unknown-code discard before STOPPED. A late result beyond the bound produces no publication. A shutdown called inside the callback is ordinary use; the in-flight unit is tracked through callback dispatch and receipt settlement before relay disposal.

S6 `publishDrain(event)` is synchronous and never throws: it calls `RelayPool.publish(event)` once on every current pool whose `healthCheck()` reports its relay connected at that instant, and nothing else. It does not call the relay set's `publish`, create an attempt, arm a timer, record an outcome, attach a listener or open a connection. It works before and after `freeze()` and does nothing once `dispose()` has started, the sole exception to S2's "publishes nothing". From the shutdown call until disposal the receipt publisher uses S6; before it, the I-SDK publication seam is unchanged. The inbound processor's `drained()` never rejects and resolves when every owed receipt is published through S6 or abandoned, or the receipt drain bound elapses. Step (4) waits concurrently for it and unchanged `settled()` before starting the one disposal, so each published owed receipt reaches every connected relay's socket before its `close()`. This is only a socket-write claim, not confirmation, storage, retry or relay `OK` tracking.

### 7.3 Receipt events (acknowledgements)

A kind-4742 event that passed every check of §7.1 (including its `p` tag equal to this client's public key) is accepted as the receipt of an outbound item only when all of these hold: its `e` tag is the event id of a non-terminal item of this client in `RECIPIENT_RECEIPT` mode, its `pubkey` equals that item's `recipient`, the item has not already taken a receipt, and `clock.now()` is before the item's `deadlineAt` (otherwise the deadline transition of §4.4 applies at once). Otherwise the receipt is ignored without an event. An accepted receipt:

- moves an item in `RELAY_ACCEPTED_AWAITING_RECEIPT` to `RECIPIENT_RECEIPT_RECEIVED`;
- for an item still in `QUEUED` or `IN_FLIGHT` (the recipient answered before any relay acknowledgement reached this client), is held on the item and causes no transition. Acceptance is still recorded only through `IN_FLIGHT` → `RELAY_ACCEPTED_AWAITING_RECEIPT` when a relay reports `ACCEPTED` (§4.3); the item then moves at once to `RECIPIENT_RECEIPT_RECEIVED`, two transitions with two events. If the item becomes terminal without an acceptance, the held receipt is discarded. A held receipt never creates or substitutes for a relay acceptance.

Relay acknowledgement (§5.3) and recipient receipt are recorded separately and never inferred from each other.

### 7.4 Inbound flow with `ports.receiveState`

This section applies only with the receive-state port of interface §8.5, to kind 4741 only. Nothing in it ever falls back to §7.2, and a paused or frozen receive state (interface §8.5) blocks every step that admits, opens, commits, commits a cursor or publishes a receipt.

1. **Load and recovery.** `start()` calls `load` after `getPublicKey()` and before any pool is prepared, bounded by two port-call timeouts of host time. After a valid snapshot, every loaded `READY` entry becomes eligible for emission (interface §7.1), then the recovery pass opens every loaded `PENDING` entry once, in stage order, through the open unit of step 4; `start()` connects relays only after it, and fails with `E_SDK_RECEIVE_STATE_FAILED` if the receive state is then paused or frozen. Each port call of the pass has its own port-call timeout; the pass has no overall bound, so its duration grows with the number of loaded `PENDING` entries.
2. **De-duplication.** After §7.1 steps 1 to 5, an id already in the durable `seen` set is not staged again: a copy of a `PENDING` id triggers one retry of that entry when its retry budget is available (step 5) and otherwise nothing; a copy of any other seen id is dropped without an event. The 4 096-id window is not used for kind 4741.
3. **Admission.** The `content` is decoded; a decoding failure or an empty result emits `INBOUND_DISCARDED` with `E_SDK_INBOUND_INVALID` and is accounted as invalid. Then `isKnownSender({ sender: pubkey })` must return `true` and no quota of interface §8.5 may be reached. `false` means not admitted: the event is not staged, opened, emitted, receipted or remembered, so a later replay can admit it. A failed, timed-out or malformed `isKnownSender` (an out-of-set value also emits `INBOUND_DISCARDED` with `E_SDK_UNKNOWN_CODE`) and a reached quota (which emits `RECEIVE_STATE_CAPACITY` once per crossing) are not non-admission: the event is not staged and the relay's barrier fails (§5.4). An admitted event is staged with `stage`, `receiptRequested` being the presence of the `r` tag; a failed or uncertain `stage` freezes the receive state. Admission and staging of one frame complete in the inbound queue before the next frame is validated; they never wait for a listener.
4. **Open unit.** At most one entry is open at a time: `openCandidate({ sender, ciphertext })`, then for `application` a `commit` with `{ type: 'application', sender, payload, receiptDue }` (`receiptDue` = `receiptRequested`) and for `reject` a `commit` with `{ type: 'rejected' }`, carrying the `ticket` unchanged. `retry`, and a failed, timed-out or malformed `openCandidate`, start no commit and leave the entry `PENDING`; an out-of-set value also emits `INBOUND_DISCARDED` with `E_SDK_UNKNOWN_CODE`, including a `receiveOutcome` own data property whose value, of any type, is not one of the three outcome strings (a missing or accessor `receiveOutcome` is malformed). The unit alternates between a newly staged entry and a backlog retry, so neither starves the other; no retry is queued for the entry already in the unit. A committed application result makes the entry `READY` and eligible for emission (interface §7.1); a committed rejection makes it `REJECTED` (a seen tombstone with no payload and no receipt, never emitted) and emits `INBOUND_DISCARDED` with `E_SDK_SESSION_FAILED`. Commit refusals and uncertain commits follow interface §8.5 (capacity: entry stays `PENDING`; paused until `resolve`; frozen).
5. **Retry budget and periodic pass.** While `RUNNING`, a periodic pass runs every catch-up interval (10 000 ms on the clock port) and queues every `PENDING` entry whose in-run retry budget is available and that is neither queued nor in the open unit; while the receive state is paused, the pass instead calls `resolve` again. An entry's budget is available from its first attempt in the run (at staging or by the recovery pass, which consume none); when an in-run retry starts, by a copy or by the pass, the budget renews 10 000 ms after that start on the clock port (an invalid clock reading at that start leaves the entry without budget for the rest of the run). Hence at most one in-run retry per entry per catch-up interval, and an entry whose budget has renewed is retried by the first pass at or after the renewal, however long earlier opens took. A `retry` never re-stages the id and never blocks later events; a permanently unclassified ciphertext stays `PENDING`, counts against the quotas and is retried at this rate; nothing is deleted.
6. **Emission and acknowledgement.** `READY` entries are emitted and redelivered as interface §7.1 states, with the redelivery pass every 60 000 ms on the clock port while `RUNNING`; `acknowledgeMessage` follows interface §4.2. No ciphertext or plaintext waits in the volatile queue of §7.1.
7. **Receipts.** A receipt obligation (`receiptsDue`) is committed with an application result whose event carried the `r` tag. It becomes eligible once a reserved listener was invoked with the entry in the current run, or once the entry is acknowledged (which proves an earlier invocation, so a still-due receipt of an acknowledged entry is published after restart). While `RUNNING` and normal, eligible obligations are processed one at a time, in load then commit order, each at most once per run: the SDK builds the receipt of §6.3 with `created_at` from `clock.now()` at that moment and a fresh `n` tag, obtains `identity.sign` (port-call timeout), and publishes it through the relay set's `publish` on the current connected pools. If no pool is connected, or the publication reached no connected current pool, the attempt is deferred, not consumed, and the next connection of a pool wakes it. A signing failure or an unusable clock reading consumes the run's attempt without a publication; a signing failure, refusal or missing `OK true` keeps the obligation in `receiptsDue`; the first observed `OK true` (`ACCEPTED`) of that publication leads to `receiptDone`. During the shutdown drain a receipt being built goes through S6 without waiting for `OK`, and without an observed `OK true` the obligation stays durable. The message is never opened again to build a receipt; duplicate receipts are allowed.
8. **Shutdown.** At the synchronous call (§4.6 step (1)) no frame is admitted, no candidate, commit, pass or receipt starts, and the periodic and redelivery passes become inert; their timers are cleared in step (4). A commit already issued completes (an uncertain one gets at most its one immediate `resolve`), and the next `load` shows its outcome; every uncommitted entry stays `PENDING`. Step (4) also waits, concurrently with its existing waits and under the same host-time bound as they (two port-call timeouts), until the open unit, the write chain and a receipt in progress have settled; a failed `start()` waits the same way before its cleanup. The §5.5 shutdown bound does not grow; a unit that has not settled within it is abandoned and its entry stays `PENDING` (a commit already issued may still take effect, and the next `load` shows it).
**Containment and durable receive in the Tor profile.** A managed containment that arrives while a
client is active revokes the affected work: `send`, `publishKeyPackage`, `invite` and `acceptInvite`
return the existing `E_SDK_SESSION_FAILED` envelope with zero effects and every preserved obligation,
including the durable receipt obligation, which is neither consumed nor emitted. The precedence of
`E_SDK_NOT_STARTED` and `E_SDK_NOT_CONFIGURED` is separate and evaluated first, exactly as interface
§4.2 fixes it. A Tor-profile `start()` on an already-contained state is rejected **before** the relay
set is prepared and before any catch-up, with the archive left readable and no cursor committed;
`E_SDK_ALREADY_STARTED` keeps its own precedence over it.

A managed containment is also observed on every live relay set, and not only through method results: in
the Tor profile the periodic supervision read of §5.2 evaluates the containment predicate, and a set that
is contained at that observation is frozen and closed at once, including an invitation set whose connection
is still opening, with the public client state unchanged and with zero subscription frames after the last
external access that precedes a send. A live session that is not contained may open in order to receive; no
receive-only restriction is imposed on an ordinary opening, and receiving is permitted without pending
outbound work. The welcome path keeps the validation it already has: `validateWelcome(..., { expectedPeer })` is called
before `joinSession`, with a private copy of the live engine disposed in `finally`, and never a
restored or restore-derived clone. A credential or welcome that does not match the expected peer
prevents the authoritative join, and no event is processed between that validation and the join.


## 8. Duplicate handling

- **Outbound.** Retransmissions republish the identical signed event with the same event id. A relay may answer a repeated event with `OK true "duplicate: …"`, which counts as `ACCEPTED` (§5.3), or with any other answer or none, which §5.3 handles like any first publication. No claim is made about how many copies a relay stores. A recipient may receive the same event from several relays or more than once from one relay, which §8 treats as duplicates.
- **Inbound.** Re-requests (§5.4), including their overlap margin, are another duplicate source. Each client remembers at most 4 096 processed inbound event ids, FIFO. With `ports.receiveState` this window serves kind 4742 only; kind 4741 is de-duplicated against the durable `seen` set of §7.4 instead, which holds every staged id in any state and is never evicted (it saturates at `maxSeen`). The rest of this bullet describes the path without the port. A valid receipt enters this window before acknowledgement processing. A kind-4741 id enters only immediately before its `session.open` call, never while waiting for a listener or when dropped for capacity; a failed open remains processed as before. This is a declared limit: the session port does not tell a failure before MLS processing from one after it, so a copy of the same id from another relay, or from a re-request, is not opened again while the id is in the window, even when the first failure was transient. Closing it needs durable receive state stored before decryption, with results kept until the application acknowledges them. Without `ports.receiveState` this limit (H17) stays declared and this document makes no such claim. With it, the conditional durable-receive exception of §2 and §7.4 applies instead: an entry whose open failed or returned `retry` stays `PENDING` and is retried by a copy of the same id or by the periodic pass within its retry budget, without a second `stage`, and only an id whose outcome was durably committed is never opened again. Waiting message ids occupy a separate bounded set and duplicate copies do not add another waiting entry. A processed duplicate is dropped without an event or second receipt. An id outside the processed window, or in a new client/process, may be opened again; no exactly-once claim follows.
- **Ordering.** Inbound events are emitted in the order this client processes them, which need not match sending order.

## 9. Delivery modules and imports

The delivery layer is split over the implementation cards of the scope record. Exact export names are fixed by each card's contract, consistently with these responsibilities. These modules are SDK-internal and are not part of the public surface.

| Card | File | Responsibility in this document |
| --- | --- | --- |
| `I-RETRY` | `styx-js/src/sdk/delivery/retry.js` | the pure `delay(n, u)` schedule and the retry-or-fail decision of §4.3, with injected clock and random values |
| `I-RELAY` | `styx-js/src/sdk/delivery/relay-pool.js` | one current `RelayPool` per relay, §5.1 to §5.5, per-relay outcomes and timeouts |
| `I-QUEUE` | `styx-js/src/sdk/delivery/outbox.js` | the item lifecycle of §4, building the outbound message event of §6.2, the record of §6.4 behind the storage port, retention |
| `I-ACK` | `styx-js/src/sdk/delivery/receipts.js` | the common structure rules of §6.1 as applied to inbound events, the receipt of §6.3, inbound validation of §7, receipts and duplicate handling of §8 |
| `M3-CATCHUP` | `styx-js/src/sdk/delivery/catch-up.js` | per-relay local-clock cursors, EOSE observation and catch-up timer of §5.4; with `ports.receiveState` the issue notice, `since` and EOSE observation are delegated to `M3-RECEIVE` |
| `M3-RECEIVE` | `styx-js/src/sdk/delivery/receive-state.js` | with `ports.receiveState` only: the durable receive state of §7.4 (seen set, entries, admission, open unit, retry budget, emission and redelivery, receipt obligations, fail-stop) and the per-pool subscription ids, barrier and durable cursors of §5.4 |
| `M3-INVITE` | `styx-js/src/sdk/invite.js` | independent invitation operations and the builders/checks of §6.5–§6.7 |
| `I-SDK` | `styx-js/src/sdk/index.js`, `styx-js/src/sdk/client.js` | assembly behind the interface |

Imports stay inside the exact amended interface §9; the only real-engine test exception belongs to #525 and does not extend product imports. The delivery modules need only this subset; each implementation card contract enumerates its own exact list from it:

- `styx-js/src/sdk/**` lane modules present at the importing card's base or in its own allowlist, as interface §9 allows;
- `styx-js/src/transport/nostr-transport.js`: `RelayPool` only;
- `styx-js/src/utils.js`: `bytesToHex`, `hexToBytes`, `utf8Encode`, `bytesToBase64`, `base64ToBytes`, `randomBytes`;
- `@noble/hashes/sha256`: `sha256`;
- `@noble/curves/secp256k1`: `schnorr`, for `schnorr.verify` of inbound structures only in `styx-js/src/sdk/**`;
- runtime globals of interface §9, among them `WebSocket` (used only inside `RelayPool`), `setTimeout`, `clearTimeout` and `queueMicrotask`.

No delivery module imports `styx-js/src/storage/**`, `styx-js/src/crypto/**`, `styx-js/src/config/**`, `styx-js/apps/**`, any other transport export (including `NostrTransport`, `OutboxWorker`, `TransportFailover`, `WebRTCTransport`, `BroadcastChannelTransport` and `NostrChatTransport`) or any new dependency.

## 10. Loopback relay test harness requirements (`T-RELAY`)

`C-DLV` writes no harness code. `T-RELAY` builds the harness inside its own allowlist `styx-js/test/sdk/integration/**`, from existing dependencies only, and the harness MUST meet these requirements:

- It is built with `WebSocketServer` from the existing `ws` development dependency and runs inside the Jest process. Before creating a client, the test process installs the `WebSocket` implementation of `ws` as the runtime global, because `RelayPool` uses the global `WebSocket` and Node 18 does not provide it (interface §9). No new dependency, container image, compose file or file outside `styx-js/test/sdk/integration/**`; the existing `styx-js/docker-compose*.yml` relay infrastructure is not used.
- Every relay listens on a loopback IP literal (`127.0.0.1` or `::1`) on an ephemeral port chosen by the operating system, and every relay URL in the tests is built from that address and port. No test contains a non-loopback `ws:` or `wss:` URL.
- It implements the NIP-01 subset this layer uses: `EVENT` (store and answer `OK` with the event id), `REQ` with `kinds`, `#p` and `ids` filters (replay stored matches, then `EOSE`, then forward live matches), and `CLOSE`. In its default mode it recomputes the event id with `sha256` from `@noble/hashes/sha256` and answers `OK false` when it differs. It does not verify signatures. This is a design choice of the harness, not a restriction of interface §9: a relay that accepts events with a wrong signature lets the tests show that the SDK's own inbound verification rejects them. Inbound signature verification is exercised through the SDK itself, with events signed by test identity ports, including events with a wrong signature.
- It offers at least these per-relay behaviours, each selectable per relay instance: normal; never answering (accepts the connection and never sends any frame); rejecting (`OK false` for every event); dropping the connection after a configurable number of frames; delaying every frame by a configurable time; delivering every matching event twice; and delivering stored events in reverse order.
- The integration tests run at least two independent relays at once and cover at least these scenarios, named as in the record of §12: `hungRelay`, a never-answering relay next to a normal one (the normal relay's outcome and the item's acceptance arrive within one per-relay timeout); `clockAheadOfHost`, an injected clock advanced past the connection phase while a connection attempt is still in progress on the host, with the late connection not counted in the result of `start()`, disposed after a failed `start()` once it settles, and used as the relay connection after a successful one; `stalledHandshake`, a relay whose WebSocket handshake never completes (a `ws` `WebSocketServer` with `noServer: true` behind a `node:http` or `node:net` listener on loopback that accepts the TCP connection and never answers the upgrade), reported `TIMED_OUT`, including when it is configured next to a normal relay at `start()` and an item is sent at once after `start()` resolves; `connectionFailsDuringAttempt`, a connection attempt that fails, or reaches `RelayPool`'s 10 000 ms timeout, during an attempt, reported `TIMED_OUT`; `connectionLostAfterPublish`, a relay that drops its connection after receiving the event and before answering, reported `UNREACHABLE`; `lateOpenAfterAcceptanceOrCancel`, a connection that opens during an attempt after the item was accepted by another relay or cancelled, with no publication on it; `signingFailureFirstAttempt`, a signing failure on the first attempt, with every relay outcome left `PENDING` and none `TIMED_OUT`, and a clock value whose `created_at` is negative or not a safe integer, with `FAILED_NOT_ACCEPTED` and `E_SDK_INTERNAL`; `receiptInLastAttempt`, `maxAttempts` 1 in `RECIPIENT_RECEIPT` mode, with the item accepted in its only attempt and then reaching `RECIPIENT_RECEIPT_RECEIVED` when the receipt arrives before the deadline, and `FAILED_NO_RECEIPT` at the deadline otherwise; `cancelDuringRetryWait`, a `cancel` whose write is in progress when a retry falls due, with no new attempt before the write settles, and the same with a failing write, after which the retry starts; `shutdownDuringAttempt`, `shutdown()` during an attempt whose timeout is about to fire, with every outcome frozen at the call; `relayLossAndReplacement`, relay loss during an attempt after publication, reported `UNREACHABLE` for that attempt with no publication on the replacement connection in it, followed by publication on the replacement connection in the next attempt; `offlineRecipient`, an offline recipient (the recipient starts after the sender's acceptance and still receives the stored message, and the sender reports `FAILED_NO_RECEIPT` or `RECIPIENT_RECEIPT_RECEIVED` according to the timing); `duplicateAndReordered`, duplicate and reordered delivery; `shutdownLostThenNewClient`, an orderly `shutdown()` with pending items reported as `LOST_ON_SHUTDOWN`, followed by a new client with a new empty store that does not see them; `lateCloseAfterReplacement`, an old socket's close that arrives after its replacement connection opened, with no open connection left after `shutdown()` resolves.
- Every test closes every relay server and client socket it opened, and asserts that the SDK leaves no open connection after `shutdown()` resolves, including when an old socket's close arrives after its replacement connection opened.

Unit tests of `I-RELAY` and `I-ACK` that need a relay build their own within their own allowlisted test file under the same requirements; no shared test-helper file exists outside a card's allowlist.

## 11. Non-claims and gates

The delivery layer is experimental, internal to the repository, not audited, not a product and not authorized for sensitive use. Third-party relays may store, refuse or drop events and may keep synthetic events after clients stop; no retention, deletion, DNS, TLS-pinning or privacy assurance follows from acceptance or readback. It claims no exactly-once delivery, ordering, cross-restart reliability, durable persistence, payload confidentiality beyond the injected session port, identity hiding, unlinkability, padding, timing protection, onion routing or metadata protection, except, with `ports.receiveState`, the conditional durable-receive exception of §2, which rests on caller semantics the SDK cannot verify. Relays and network observers see public keys, the `p`, `e`, `v`, `n` and `r` tags, timing, sizes and network metadata; a receipt also tells the sender's relays that a holder of the recipient's key answered. Relay acceptance and recipient receipt are distinct, and neither proves that a person read a message. Because every item is retained for the client's lifetime, the client's memory grows with the number of items sent; a long-running caller creates a new client to release it.

Relays see a re-request every catch-up interval on connected pools. Catch-up is best effort: relays may rate-limit it or ignore `since`; events older than the local cursor minus 120 seconds may be missed, and ids evicted from the unchanged duplicate window may be opened again. A relay's EOSE affects only its own cursor, not another relay's. No catch-up occurs when the injected clock's timers do not fire.

The cost bounds of §7.1 limit what the inbound queue retains after decoding, not the transport's JSON decoding of each frame, which happens before them: a relay can still make the client decode one large frame before it is dropped. A relay that fills the bounds can make the client drop other relays' frames, as with the count bound.

With `ports.receiveState`, `EOSE` is still no proof of completeness: events never delivered by any relay, or lost before `stage`, remain unrecoverable. Admission filtering acts after decoding, validation and signature verification, so it protects the durable state and MLS processing, not network, CPU or inbound-queue availability; there is no per-sender fairness, and permanently unclassified ciphertext from a known sender occupies capacity and is retried once per catch-up interval. No retry, redelivery or catch-up pass runs when the injected clock's timers do not fire.

These statements stay in force verbatim:

- "Styx is under active development and has **not** completed an independent security audit. Do not use current builds for sensitive, high-risk, or life-critical use."
- "C0.3 remains `NO-GO` for implementation alignment, demo, product, and sensitive use."

Implementation of this contract (`I-RETRY`, `I-RELAY`, `I-QUEUE`, `I-ACK`, `I-SDK`, `T-RELAY`) starts only after every `beforeImplementation` gate of the M3 scope record holds, including the owner hash-ratification of this exact file and of `O-SCEN3`, and their merge into `m3/integration`. `O-SCEN3` is written by a model vendor different from the author vendor of this document.

Invitation relays see KeyPackage publishers and the named invitee in p, plus size/timing; protection of the rumor depends entirely on the injected wrap port. Failed join may consume the KeyPackage while the inviter retains a group; fresh engines, ports and clients are required on both sides. A failed `startSession` is `E_SDK_SESSION_FAILED` with no rollback either: the SDK passes the fetched KeyPackage bytes to the session port and cannot validate them at MLS level, so state that the port created for the failed attempt may remain in the caller's engine, and repeated failures may make it grow; the SDK makes no claim about it. A late join after shutdown may leave an unreported group. No Marmot compatibility, service for organizations, deployment or sensitive use is authorized.

## 12. Machine-readable normative record

The JSON below is normative and closed. Prose clarifies but does not widen it. Duplicate keys are invalid.

<!-- styx-m3-delivery-layer-json:v1:start -->
```json
{
  "schema": "styx-m3-delivery-layer/v1",
  "closed": true,
  "card": "C-DLV",
  "sdkInterfaceVersion": "styx-m3-sdk/0.4.0-experimental",
  "sdkWireVersion": "styx-m3-sdk/0.3.0-experimental",
  "sdkInterfaceDoc": {
    "path": "docs/architecture/m3/sdk-interface.md",
    "sha256": "cf52a240bab6c92db4a4d178ff36e74a16c53d8d41c1298ed4b3c8a5134e87f2",
    "surfaceAmendment": "the reviewed SDK bytes at the head of this change, which add the closed version set, the transport profile and its codes; the earlier M3-RECEIVE-2 surface amendment stays historical"
  },
  "publicSurfaceChanged": true,
  "surfaceAmendment": "M3-RECEIVE-1: interface 0.4.0 (eventId, acknowledgeMessage, config.receive, ports.receiveState, five codes, three event kinds); wire unchanged",
  "receiveWaiting": {
    "appliesTo": "without ports.receiveState",
    "storage": "volatile ciphertext only; no plaintext queue or disk writes",
    "bound": "raw queue + validation in progress + validated ciphertext waiting <= 1024; plus one active open/delivery",
    "costBound": "the same entries: summed cost <= inboundRetainedCostMax, each cost computed once at queueing (section 7.1); a frame over inboundFrameCostMax is replaced by a marker of cost 16 discarded with E_SDK_INBOUND_INVALID at its turn; charge released at discard, duplicate, receipt, admission, the start of the open or shutdown()",
    "requiresListenerBeforeOpen": true,
    "processedMessageIdAt": "immediately before session.open, not at admission or capacity drop",
    "waitingDuplicateIds": "separate bounded set; no second waiting entry",
    "ordering": "local admitted message order only; receipts may pass waiting messages",
    "overflow": "drop newest raw frame, no processed mark; later relay replay may be admitted",
    "unsubscribe": "pause new opens when last listener removed; reserved in-flight callbacks still invoked",
    "shutdown": "drop unopened ciphertext; bounded settlement of already-reserved open/delivery and receipt after invocation",
    "recoveryAfterRestart": false
  },
  "parameters": {
    "maxAttempts": {
      "min": 1,
      "max": 10,
      "default": 5
    },
    "deadlineMs": {
      "min": 30000,
      "max": 600000,
      "default": 120000
    },
    "perRelayTimeoutMs": {
      "min": 11000,
      "max": 30000,
      "default": 12000
    },
    "receiptModeDefault": "RELAY_ACCEPTANCE_ONLY",
    "connectTimeoutMs": {
      "min": 1000,
      "max": 10000,
      "default": 10000,
      "tor": {
        "min": 10000,
        "max": 120000,
        "default": null,
        "mandatory": true
      }
    },
    "torProfile": {
      "noDefaults": true,
      "mandatory": [
        "connectTimeoutMs",
        "perRelayTimeoutMs",
        "maxAttempts",
        "deadlineMs"
      ],
      "ranges": {
        "connectTimeoutMs": [
          10000,
          120000
        ],
        "perRelayTimeoutMs": [
          15000,
          180000
        ],
        "deadlineMs": [
          60000,
          600000
        ],
        "maxAttempts": [
          1,
          3
        ]
      },
      "constraints": [
        "connectTimeoutMs < perRelayTimeoutMs",
        "maxAttempts * perRelayTimeoutMs <= deadlineMs",
        "deadlineMs >= perRelayTimeoutMs + W"
      ],
      "rejection": "E_SDK_INVALID_CONFIG with zero attempts",
      "designChoice": "not validated by the negative transport report; no value or percentile derived from it",
      "validatorRules": {
        "direct": "minimum, maximum and default; the historical cross-field rule applies",
        "tor": "own minimum and maximum, mandatory with no default, and the three Tor constraints evaluated on each configuration; the direct-profile cross-field rule does not apply"
      },
      "constraintForm": "deadlineMs >= perRelayTimeoutMs + floor(perRelayTimeoutMs / 2), the exact integer form",
      "acceptInviteBoundary": "the deadline starts before the connection phase; a Welcome already available at the boundary of constraint 3 is still joined"
    }
  },
  "fixed": {
    "portCallTimeoutMs": "floor(perRelayTimeoutMs / 2)",
    "portCallTimer": "host",
    "receiptDrainBoundMs": "portCallTimeoutMs",
    "receiptDrainTimer": "host",
    "payloadMaxBytes": 65536,
    "queueBoundNonTerminal": 256,
    "terminalSlackMs": 1000,
    "inboundDuplicateWindow": 4096,
    "inboundPendingBound": 1024,
    "inboundFrameCostMax": 1048576,
    "inboundRetainedCostMax": 16777216,
    "barrierFailedIdsBound": 4096,
    "relaySupervisionMs": 1000,
    "catchUpIntervalMs": 10000,
    "catchUpMarginSeconds": 120,
    "receiveRetryIntervalMs": 10000,
    "receiveRedeliveryIntervalMs": 60000,
    "acknowledgeMessageBoundMs": "5 * portCallTimeoutMs",
    "receiveStateSettleBoundMs": "2 * portCallTimeoutMs",
    "keyPackageLifetimeSeconds": 3600,
    "keyPackageMaxBytes": 65536,
    "welcomeMaxBytes": 262144,
    "ratchetTreeMaxBytes": 262144,
    "giftWrapMaxContentCharacters": 1048576,
    "inboundContentMaxCharacters": 349528,
    "inboundTagListMax": 4,
    "inboundTagElementsMax": 2,
    "keyPackageMaxFutureSeconds": 600,
    "invitationCandidatePendingBound": 1024,
    "invitationExaminedWrapWindow": 4096,
    "deadlineMarginMs": "W = floor(perRelayTimeoutMs / 2), Tor profile only",
    "cleanupLimitMs": "L = floor(perRelayTimeoutMs / 2) - 1000, Tor profile only",
    "cleanupReserveMs": 1000,
    "torInitialPhaseNominalMs": "perRelayTimeoutMs, 15000 to 180000 in the Tor ranges",
    "cleanupTotalIntervalMs": "L + R_clean, never above P; applies to every factory client"
  },
  "backoff": {
    "baseMs": 1000,
    "capMs": 30000,
    "formula": "base(n)=min(1000*2^(n-1),30000); delay(n,u)=floor(base(n)/2)+floor(u*base(n)/2^33); u=random.nextUint32()",
    "retryAfterAcceptance": false,
    "failWhen": [
      "attempts == maxAttempts",
      "clock.now() + delay >= deadlineAt"
    ],
    "afterAcceptance": "no further attempt; in RECIPIENT_RECEIPT the accepted attempt is the last and ends only at receipt, deadline, fault, cancel or shutdown"
  },
  "deadline": {
    "from": "createdAt",
    "clock": "clock port",
    "hostBackstopMs": "deadlineMs + terminalSlackMs",
    "backstopArmedAt": "admission clock reading, after put and before seal",
    "checkedBeforeSuccessOrAttempt": true,
    "fromNonAccepted": "FAILED_NOT_ACCEPTED",
    "fromAwaitingReceipt": "FAILED_NO_RECEIPT"
  },
  "hostBackstops": [
    "deadline",
    "attemptTimeout",
    "startConnectionPhase",
    "portCall"
  ],
  "attemptTimerArmedAt": "publication start (after the first signature)",
  "lifecycle": {
    "deliveryId": "d + per-client decimal counter",
    "retention": "every item for the client lifetime",
    "continuationRecheck": true,
    "cancelWritesBeforeCommit": true,
    "uniqueEventIds": "per client, at most 3 n-tag redraws, then E_SDK_INTERNAL",
    "shutdownLostAtCall": true,
    "shutdownWaitsForCallsInProgress": true,
    "shutdownKeepsActive": [
      "portCall",
      "startConnectionPhase",
      "ownedReceiptDrain"
    ],
    "shutdownInertDeliveryTimers": [
      "attemptTimeout",
      "retry",
      "deadline",
      "relaySupervision",
      "reconnection",
      "catchUp"
    ],
    "shutdownClearsDeliveryTimersAt": "step 4, after LOST_ON_SHUTDOWN events",
    "catchUpTimer": {
      "clock": "clock port only",
      "armedAt": "successful start",
      "failedStart": false,
      "inertFrom": "synchronous shutdown step 1",
      "clearedAt": "shutdown step 4"
    },
    "afterShutdownCall": {
      "start": "E_SDK_CLIENT_STOPPED",
      "send": "E_SDK_CLIENT_STOPPED",
      "getDelivery": "unchanged (interface 4.2)",
      "cancel": "E_SDK_CLIENT_STOPPED",
      "onEvent": "unchanged (interface 4.2)",
      "shutdown": "E_SDK_CLIENT_STOPPED"
    },
    "callsInProgressAtShutdown": {
      "startBeforeCompletion": "E_SDK_CLIENT_STOPPED",
      "sendBeforePut": "E_SDK_CLIENT_STOPPED",
      "sendAfterPut": "completes; admitted item LOST_ON_SHUTDOWN",
      "cancel": "E_SDK_CLIENT_STOPPED after its write settles"
    },
    "connectionClosed": "close() started, no reference held, no send or receive"
  },
  "queueStates": [
    "QUEUED",
    "IN_FLIGHT",
    "RELAY_ACCEPTED_AWAITING_RECEIPT",
    "RELAY_ACCEPTED",
    "RECIPIENT_RECEIPT_RECEIVED",
    "FAILED_NOT_ACCEPTED",
    "FAILED_NO_RECEIPT",
    "CANCELLED",
    "LOST_ON_SHUTDOWN"
  ],
  "transitionsUsed": {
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
  "lastCodes": [
    "E_SDK_STORAGE_FAILED",
    "E_SDK_IDENTITY_FAILED",
    "E_SDK_INTERNAL",
    "E_SDK_UNKNOWN_CODE",
    "E_SDK_TRANSPORT_UNAVAILABLE"
  ],
  "codesUsed": [
    "E_SDK_INVALID_ARGUMENT",
    "E_SDK_PAYLOAD_TOO_LARGE",
    "E_SDK_QUEUE_FULL",
    "E_SDK_SESSION_FAILED",
    "E_SDK_STORAGE_FAILED",
    "E_SDK_IDENTITY_FAILED",
    "E_SDK_NO_RELAY_AVAILABLE",
    "E_SDK_STORAGE_NOT_EMPTY",
    "E_SDK_UNKNOWN_DELIVERY",
    "E_SDK_DELIVERY_TERMINAL",
    "E_SDK_CLIENT_STOPPED",
    "E_SDK_INBOUND_INVALID",
    "E_SDK_INTERNAL",
    "E_SDK_UNKNOWN_CODE",
    "E_SDK_INVALID_CONFIG",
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
  "relays": {
    "poolPerRelay": true,
    "poolReplacedAfterLoss": true,
    "autoReconnectClearedVia": "disconnectAll before connectAll",
    "subscribeBeforeConnect": true,
    "transportCalls": [
      "constructor",
      "disconnectAll",
      "subscribe",
      "messages",
      "connectAll",
      "healthCheck",
      "publish",
      "dispose"
    ],
    "transportCallsNever": [
      "reconnect",
      "addRelay",
      "removeRelay",
      "publishAndVerify",
      "underscorePrefixedProperties"
    ],
    "startPhaseMs": "perRelayTimeoutMs",
    "reconnectInterval": "delay(k,u) by consecutive failures of that relay",
    "closeWaitsForConnectSettleMs": 10000,
    "lateConnection": "tracked until connectAll settles (host time); never counts in connectedRelays; after a successful start it becomes the relay connection, after a failed start it is disposed once settled",
    "subscriptionIds": {
      "withoutReceiveState": "one per client: s + 32 lowercase hex",
      "withReceiveState": "<base>.<n> per pool, n counting the pools of that relay from 1; first REQ, re-requests and frame matching",
      "otherIdFrames": "no effect"
    },
    "reRequestFilter": "decided by the return of its subscriptionSince issue notice, as at pool preparation; the explicit since only without the option",
    "closeWaitsForConnectSettleMsByProfile": {
      "poolSeam": "the historical fixed 10000 ms host timer",
      "factoryProfiles": "the profile's connectTimeoutMs, up to 120000 ms in the Tor profile"
    },
    "catchUpTimer": "clock port only, best effort, no host backstop; unchanged in both profiles"
  },
  "relayOutcomeRules": {
    "outcomes": [
      "PENDING",
      "ACCEPTED",
      "REJECTED",
      "TIMED_OUT",
      "UNREACHABLE"
    ],
    "publishReturnedZero": "PENDING",
    "publishAfterOpen": "once, only while RUNNING, IN_FLIGHT in the same attempt and before the deadline",
    "connectionLostAfterPublish": "UNREACHABLE",
    "okFrame": "exactly [\"OK\", event id, boolean, string]; any other OK frame ignored",
    "okTrue": "ACCEPTED",
    "okFalse": "REJECTED",
    "noOkWithinPerRelayTimeout": "TIMED_OUT",
    "acceptedSticky": true,
    "okMatchedBy": "event id and relay, while that relay is PENDING in the latest attempt",
    "okAttributedToAttempt": false,
    "okAfterSettleIgnored": true,
    "settleWindow": "until the attempt timeout, also after the item is terminal (after FAILED_NOT_ACCEPTED or CANCELLED only PENDING -> TIMED_OUT, OK frames ignored); only shutdown freezes PENDING; an item that becomes terminal before its first publication phase begins (no attempt timeout ever armed: first-attempt signing failure, deadline, cancel or fault before it, failed put with failed cleanup) keeps every entry PENDING; once a publication phase has begun, its attempt timeout stays armed even if every publish returned 0",
    "hungRelayBlocksOthers": false
  },
  "wire": {
    "normative": false,
    "versionTag": "styx-m3-sdk/0.3.0-experimental",
    "eventKeys": [
      "id",
      "pubkey",
      "created_at",
      "kind",
      "tags",
      "content",
      "sig"
    ],
    "id": "sha256(utf8(JSON.stringify([0,pubkey,created_at,kind,tags,content])))",
    "signature": "identity.sign over id (BIP-340); verified on inbound structures only",
    "outboundSelfVerify": false,
    "message": {
      "kind": 4741,
      "tags": [
        "p",
        "v",
        "n"
      ],
      "optionalTag": "r",
      "content": "base64(ciphertext)"
    },
    "receipt": {
      "kind": 4742,
      "tags": [
        "p",
        "e",
        "v",
        "n"
      ],
      "content": ""
    },
    "subscriptionFilter": {
      "kinds": [
        4741,
        4742
      ],
      "pTag": "own public key",
      "since": {
        "first": false,
        "replacementAndReRequest": "syncedUntil - 120 when a cursor exists, otherwise absent",
        "withReceiveState": "max(0, syncedUntil - 120) from a loaded or committed cursor, also on the first REQ; absent when no cursor, skewed cursor or invalid clock reading"
      },
      "limit": false
    },
    "inboundEventOwnKeys": "exactly the seven, each enumerable; a non-enumerable or symbol own key counts",
    "sizeInspected": "inbound content string length only, at most 349528 characters, before decoding; no ciphertext bytes; no outbound check",
    "invitation": {
      "keyPackage": {
        "kind": 4743,
        "tags": [
          "v",
          "expiration"
        ],
        "content": "canonical base64, 1..65536 bytes",
        "expiration": "created_at + 3600 decimal"
      },
      "rumor": {
        "kind": 4744,
        "keys": [
          "pubkey",
          "created_at",
          "kind",
          "tags",
          "content"
        ],
        "tags": [
          "e",
          "v"
        ],
        "payloadKeys": [
          "welcome",
          "ratchetTree"
        ],
        "eachBytes": "1..262144"
      },
      "wrap": {
        "kind": 1059,
        "tags": [
          "p"
        ],
        "contentMaxCharacters": 1048576,
        "cryptography": "caller identity port; kind 13 seal and fresh wrapping key; NIP-44 v2"
      },
      "invalidCandidate": "ignore without event",
      "keyPackageFuture": "created_at more than 600 s after floor(clock.now()/1000) is not a valid candidate",
      "keyPackageExpiredWelcome": "ignored when the reading before join is at or after the own KeyPackage expiration * 1000; same reading as the deadline check",
      "fetchSilentRelay": "a relay silent for the whole fetch wait, or answering after it, does not contribute; no completeness claim",
      "joinFailure": "the first passing candidate's failed join ends the operation; no later candidate is tried",
      "pendingCandidates": "at most 1024 unexamined per operation; frames beyond are dropped; examined candidates not retained",
      "repeatedWrap": "same wrap pubkey and content not unwrapped again while its sha256 digest is in the acceptance window (4096 most recent, FIFO, recorded after id and signature checks); an evicted pair may be unwrapped again",
      "inviter": "both rumor.pubkey and sealSigner equal explicit inviter"
    }
  },
  "record": {
    "fields": [
      "deliveryId",
      "recipient",
      "receiptMode",
      "state",
      "attempts",
      "createdAt",
      "deadlineAt",
      "lastCode",
      "relayOutcomes",
      "ciphertext",
      "event"
    ],
    "persistedFormat": false,
    "authoritative": "in-memory view",
    "storageCalls": {
      "put": "admission, before seal; record ciphertext null and dated by the pre-write reading",
      "update": "after every recorded transition and for cancel",
      "remove": "undo a failed admission; once more after a put that outlived its port-call timeout has settled, unless shutdown was called",
      "list": "start emptiness check; two ordered synchronous passes (closed slots, then shape), linear in the listed data, no paging or length bound",
      "get": "never"
    }
  },
  "receipts": {
    "requestedBy": "r tag in RECIPIENT_RECEIPT mode",
    "sentAfter": "successful open and actual invocation of at least one reserved MESSAGE_RECEIVED listener",
    "sentAtMostOncePerEventIdInWindow": true,
    "signingBlocksInboundQueue": "no for validation and acknowledgement of later frames; the next admitted open waits until the owed receipt is published or abandoned",
    "retry": false,
    "acceptedWhen": [
      "every inbound check of section 7.1, including p tag equal to own public key",
      "e tag is a non-terminal RECIPIENT_RECEIPT item",
      "pubkey equals item recipient",
      "first receipt for the item",
      "clock.now() < deadlineAt"
    ],
    "earlyReceiptHeldUntilAcceptance": true,
    "receiptImpliesRelayAcceptance": false,
    "receiptProvesOpening": false,
    "receiptProvesReading": false,
    "withReceiveState": "section 7.4: durable obligation, eligible after reserved listener invocation or acknowledgement, at most once per run, deferred without a connected pool, receiptDone after first OK true"
  },
  "duplicates": {
    "outboundSameEventOnRetransmit": true,
    "inboundWindow": 4096,
    "inboundDuplicateEmits": "nothing",
    "exactlyOnce": false,
    "ordering": false,
    "inboundWithReceiveState": "durable seen set for kind 4741; window for kind 4742 only"
  },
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
    "relayUrlsInjectedOnly": true,
    "torProfileIsNotASecurityClaim": true,
    "torProfileNoFallback": true
  },
  "modules": {
    "I-RETRY": [
      "styx-js/src/sdk/delivery/retry.js"
    ],
    "I-RELAY": [
      "styx-js/src/sdk/delivery/relay-pool.js"
    ],
    "I-QUEUE": [
      "styx-js/src/sdk/delivery/outbox.js"
    ],
    "I-ACK": [
      "styx-js/src/sdk/delivery/receipts.js"
    ],
    "M3-CATCHUP": [
      "styx-js/src/sdk/delivery/catch-up.js"
    ],
    "M3-RECEIVE": [
      "styx-js/src/sdk/delivery/receive-state.js"
    ],
    "I-SDK": [
      "styx-js/src/sdk/index.js",
      "styx-js/src/sdk/client.js"
    ],
    "M3-INVITE": [
      "styx-js/src/sdk/invite.js"
    ]
  },
  "imports": {
    "lane": "styx-js/src/sdk/** modules present at the importing card base or in its own allowlist",
    "transport": {
      "styx-js/src/transport/nostr-transport.js": [
        "RelayPool"
      ]
    },
    "utils": [
      "bytesToHex",
      "hexToBytes",
      "utf8Encode",
      "bytesToBase64",
      "base64ToBytes",
      "randomBytes"
    ],
    "packages": {
      "@noble/hashes/sha256": [
        "sha256"
      ],
      "@noble/curves/secp256k1": [
        "schnorr"
      ]
    },
    "srcSchnorrUse": "verify only, inbound",
    "noImport": [
      "styx-js/src/storage/**",
      "styx-js/src/crypto/**",
      "styx-js/src/config/**",
      "styx-js/apps/**"
    ],
    "forbiddenTransportExports": [
      "NostrTransport",
      "OutboxWorker",
      "TransportFailover",
      "WebRTCTransport",
      "BroadcastChannelTransport",
      "NostrChatTransport"
    ],
    "newDependency": false,
    "withinSdkInterfaceSection9": true
  },
  "harness": {
    "card": "T-RELAY",
    "path": "styx-js/test/sdk/integration/**",
    "builtFrom": "ws WebSocketServer",
    "nodeWebSocketGlobal": "ws WebSocket installed as global before client creation",
    "hosts": [
      "127.0.0.1",
      "::1"
    ],
    "port": "ephemeral",
    "newDependency": false,
    "dockerCompose": false,
    "nip01Subset": [
      "EVENT",
      "OK",
      "REQ",
      "EOSE",
      "CLOSE"
    ],
    "behaviours": [
      "normal",
      "neverAnswering",
      "rejecting",
      "dropAfterFrames",
      "delayFrames",
      "duplicateDelivery",
      "reverseOrder"
    ],
    "minRelays": 2,
    "signatureVerification": false,
    "scenarios": [
      "hungRelay",
      "clockAheadOfHost",
      "stalledHandshake",
      "connectionFailsDuringAttempt",
      "connectionLostAfterPublish",
      "lateOpenAfterAcceptanceOrCancel",
      "signingFailureFirstAttempt",
      "receiptInLastAttempt",
      "cancelDuringRetryWait",
      "shutdownDuringAttempt",
      "relayLossAndReplacement",
      "offlineRecipient",
      "duplicateAndReordered",
      "shutdownLostThenNewClient",
      "lateCloseAfterReplacement"
    ],
    "cDlvWritesHarnessCode": false
  },
  "invitation": {
    "portCallTimeout": "floor(perRelayTimeoutMs / 2), host timer",
    "fetch": "every connected EOSE or perRelayTimeoutMs",
    "publication": "first acceptance or perRelayTimeoutMs",
    "wait": "deadlineMs from admission, host backstop deadlineMs + 1000, check before join",
    "hostBounds": {
      "publishAndInvite": "2 port-call timeouts + 3 perRelayTimeoutMs + 10000",
      "accept": "deadlineMs + 1000 + 2 port-call timeouts + 10000"
    },
    "shutdown": "step 1 freeze; step 2 does not wait; step 4 dispose after lost events concurrently with delivery; resolve stopped",
    "shutdownAdditionalBound": "one perRelayTimeoutMs plus one port-call timeout",
    "stateRollback": false,
    "startSessionFailure": "E_SDK_SESSION_FAILED; caller engine state may remain; no claim"
  },
  "receiveState": {
    "appliesTo": "ports.receiveState only; kind 4741 only",
    "conditionalDurableReceiveException": "interface section 2 bound 2 and 8.5; default without the port unchanged",
    "load": "once in start before any pool is prepared; host bound 2 * portCallTimeoutMs",
    "recoveryPass": "every loaded PENDING entry once in stage order before the first relay connection; no overall bound",
    "deduplication": "durable seen set; copy of a PENDING id triggers one retry when its budget is available; other seen ids dropped",
    "admission": [
      "content decodes to non-empty bytes",
      "isKnownSender true",
      "no quota reached"
    ],
    "notAdmitted": "not staged, opened, emitted, receipted or remembered",
    "stageBeforeOpen": true,
    "openUnit": "one at a time; alternates newly staged and backlog retry",
    "unknownReceiveOutcome": "any own data value other than application, retry or reject, of any type: INBOUND_DISCARDED E_SDK_UNKNOWN_CODE, entry stays PENDING",
    "retryBudget": {
      "availableFrom": "first attempt in the run (staging or recovery pass consume none)",
      "renewsAfterRetryStartMs": 10000,
      "clock": "clock port",
      "invalidClockAtRetryStart": "no budget for the rest of the run",
      "perEntryPerInterval": 1
    },
    "periodicPass": {
      "intervalMs": 10000,
      "while": "RUNNING",
      "queues": "every PENDING entry with available budget, not queued and not in the open unit",
      "paused": "calls resolve instead"
    },
    "redeliveryPassMs": 60000,
    "barrier": {
      "countedBeforeQueue": true,
      "includesLiveFramesAfterEose": true,
      "accounted": [
        "staged",
        "durably seen",
        "invalid",
        "receipt",
        "isKnownSender false"
      ],
      "failure": [
        "queue drop",
        "isKnownSender failure",
        "stage failure or uncertainty",
        "commit refusal or uncertainty",
        "quota reached",
        "paused or frozen"
      ],
      "knownIdFailureCleared": "when the id is later staged, seen or not admitted, or its entry committed or resolved",
      "unidentifiedFailure": "blocks cursor commits for that relay for the rest of the run",
      "failedIdsBound": "barrierFailedIdsBound distinct ids per relay; one more clears them and blocks cursor commits for that relay for the rest of the run",
      "laterCleanEoseClears": false
    },
    "cursorCommit": {
      "on": "EOSE of the current pool id",
      "value": "earliest issue time among that pool outstanding requests",
      "outstandingKept": "only the earliest outstanding request per pool, the first of equal issue times",
      "waitsFor": "every frame of that relay counted before the EOSE accounted",
      "requires": [
        "no barrier failure on the relay",
        "normal receive state",
        "greater than stored cursor or stored cursor skewed",
        "no invitation active",
        "request issued after the last invitation ended"
      ],
      "write": "commitCursor({ relay, generation: n, syncedUntil })",
      "fromCreatedAt": false
    },
    "clockSkew": {
      "when": "cursor syncedUntil > floor(clock.now() / 1000) at a request issue",
      "effect": "no since; value not reused; next complete barrier replaces it even when lower",
      "event": "RECEIVE_STATE_CLOCK_SKEW once per relay per run"
    },
    "invitationOperations": [
      "invite",
      "acceptInvite"
    ],
    "shutdown": "no admission, candidate, commit, pass or receipt starts; uncommitted entries stay PENDING; open unit, write chain and receipt in progress awaited within 2 * portCallTimeoutMs, concurrent with step-4 waits; a unit not settled by then stays PENDING",
    "shutdownBoundGrowthMs": "0"
  },
  "torTransportBudget": {
    "appliesTo": "a client whose transport.socketFactory is present",
    "scope": "per relay set and per endpoint",
    "unit": "consecutive transport failures of attempts started in operation",
    "phases": [
      "initial connection (one attempt per endpoint, no replacement)",
      "operation"
    ],
    "attribution": "the phase in which the attempt started, never the phase of its outcome",
    "entryToOperation": "counter starts at zero",
    "structuralFactoryRefusal": "exhausts the endpoint budget immediately, in any phase",
    "relayOnlyError": "neither consumes nor exhausts the transport budget",
    "explicitRelayCause": "resets counter and terminality",
    "unknownCause": "neutral, neither increments nor resets",
    "exhaustion": "three consecutive transport failures of operational attempts",
    "historicalCyclePreserved": true,
    "attemptSuspension": false,
    "terminalDeliveryResurrection": false,
    "decisionPoint": "onAttemptSettled(item, attempt)",
    "decisionGuards": "G3 containment guard before and after every external clock access",
    "sufficientCondition": "same delivery still IN_FLIGHT without acceptances, valid clock reading before deadlineAt, every endpoint still exhausted",
    "sufficientResult": "FAILED_NOT_ACCEPTED with lastCode E_SDK_TRANSPORT_UNAVAILABLE",
    "transportOutcomeField": {
      "name": "transportOutcome",
      "surface": "internal only, carried by onEndpointOutcome(endpoint, relayOutcome, transportOutcome)",
      "values": [
        "TRANSPORT_OPENED",
        "TRANSPORT_FAILURE",
        "TRANSPORT_EXHAUSTED",
        "TRANSPORT_RESET",
        "TRANSPORT_NEUTRAL",
        "TRANSPORT_CANCELLED"
      ],
      "relayOutcomesUnchanged": [
        "PENDING",
        "ACCEPTED",
        "REJECTED",
        "TIMED_OUT",
        "UNREACHABLE"
      ],
      "causeMapping": {
        "PROXY_UNREACHABLE": "TRANSPORT_FAILURE",
        "PROXY_REFUSED": "TRANSPORT_FAILURE",
        "TLS_FAILED": "TRANSPORT_FAILURE",
        "TARGET_UNREACHABLE": "TRANSPORT_RESET",
        "UPGRADE_REFUSED": "TRANSPORT_RESET",
        "absentOrUnknown": "TRANSPORT_NEUTRAL",
        "CANCELLED": "no transportOutcome at all: caller cancellation produces no outcome",
        "structuralRefusal": "TRANSPORT_EXHAUSTED",
        "usefulOpening": "TRANSPORT_OPENED"
      },
      "inPublicEvents": false,
      "inPersistedRecord": false
    },
    "socketTransportSeam": "creates sockets; the public factory; mutually exclusive with the pool seam",
    "failClosedPoints": [
      "first delivery socket and the independent invitation set",
      "replacement, backoff and orphan handling",
      "pool reconnection disabled for injected sockets",
      "receive state and catch-up without autonomous networking",
      "freeze and dispose order: cancel, close, await confirmation or L, dispose",
      "G3 guard immediately before every socket send"
    ],
    "prohibitedFallbacks": [
      "environment proxy variables",
      "redirects",
      "discovery",
      "NIP-05",
      "electronic mail",
      "WebRTC",
      "push"
    ],
    "hostTimers": "ordinary supervision, catch-up re-request, periodic receive-state pass, redelivery pass and receipt drain carry a host backstop of the same delay in the Tor profile",
    "containmentRevocation": "E_SDK_SESSION_FAILED with zero effects and preserved obligations; NOT_STARTED and NOT_CONFIGURED keep their own precedence",
    "torStartOnContainedState": "rejected before the relay set and before catch-up, archive readable, no cursor committed; E_SDK_ALREADY_STARTED keeps precedence",
    "welcomeValidation": "validateWelcome with expectedPeer before joinSession, private engine copy disposed in finally, never a restore-derived clone",
    "poolSeam": "transport.create, in-process fakes only, never reached from public wiring",
    "socketOwnership": "owned from the factory return, including while connecting; closed in every readyState",
    "closeOrder": "cancel, close, await the release confirmation for at most L, dispose, with R_clean after L inside P",
    "missingConfirmationSurface": "the delivery diagnostics of the attempt; never a public event, a persisted record or a result code",
    "connectionSettleBound": "the profile's connectTimeoutMs in a factory client; the historical fixed 10000 ms only on the pool seam",
    "containmentObservation": "the periodic supervision read evaluates the containment predicate; a contained set is frozen and closed at once, including an invitation set still opening, with zero REQ after the last external access before a send",
    "receiveOnlyRestriction": false,
    "causeChannel": {
      "property": "a typed property of the socket onerror and onclose event",
      "closedSet": [
        "PROXY_UNREACHABLE",
        "PROXY_REFUSED",
        "TARGET_UNREACHABLE",
        "TLS_FAILED",
        "UPGRADE_REFUSED",
        "CANCELLED"
      ],
      "transportClass": [
        "PROXY_UNREACHABLE",
        "PROXY_REFUSED",
        "TLS_FAILED"
      ],
      "relayClass": [
        "TARGET_UNREACHABLE",
        "UPGRADE_REFUSED"
      ],
      "precedence": [
        "local cancellation",
        "explicit cause",
        "timeout"
      ],
      "cancelled": "no outcome and no consumption; the cleanup close never overwrites a recorded cause",
      "unknownCause": "relay-class and neutral",
      "hops": [
        "event to pool",
        "pool to relay set to client",
        "relay set to outbox"
      ],
      "endpointCallback": "onEndpointOutcome(endpoint, relayOutcome, transportOutcome), before disposal, including with zero connected relays",
      "aggregation": {
        "allTransportFailuresZeroConnected": "E_SDK_TRANSPORT_UNAVAILABLE",
        "mixedZeroConnected": "E_SDK_NO_RELAY_AVAILABLE",
        "atLeastOneConnected": "successful start",
        "orderIndependent": true,
        "stillConnectingAtPhaseEnd": "not a transport failure"
      }
    }
  },
  "persistenceOfNewOutcomes": {
    "schemaChange": false,
    "representation": "the two new codes are ordinary string values of the existing lastCode field",
    "previousReader": "isKnownResultCode(code, 'styx-m3-sdk/0.4.0-experimental') returns false, and interface 5.3 makes an out-of-set code fail closed as E_SDK_UNKNOWN_CODE with no reinterpretation, no rewrite and no throw",
    "rollbackProof": "write with 0.5.0, re-read with 0.4.0, E_SDK_UNKNOWN_CODE with zero effects, plus git apply --reverse --check of the documentation delta",
    "operatingCode": "E_SDK_TRANSPORT_UNAVAILABLE only",
    "configurationCode": "E_SDK_PROFILE_VIOLATION never reaches lastCode: it is a createStyxClient result only, and interface 5.4 excludes it from every operational surface",
    "rollbackProofStatus": "documented requirement for the implementation package, not executed here: no product code exists at this stage, so the re-read cannot be run. What is executed here is the documentation rollback (git apply --reverse --check of the delivered delta) and the record check that a previous reader returns false for the new codes."
  },
  "lastCodesByVersion": {
    "styx-m3-sdk/0.4.0-experimental": [
      "E_SDK_STORAGE_FAILED",
      "E_SDK_IDENTITY_FAILED",
      "E_SDK_INTERNAL",
      "E_SDK_UNKNOWN_CODE"
    ],
    "styx-m3-sdk/0.5.0-experimental": [
      "E_SDK_STORAGE_FAILED",
      "E_SDK_IDENTITY_FAILED",
      "E_SDK_INTERNAL",
      "E_SDK_UNKNOWN_CODE",
      "E_SDK_TRANSPORT_UNAVAILABLE"
    ]
  },
  "codesUsedByVersion": {
    "styx-m3-sdk/0.4.0-experimental": [
      "E_SDK_INVALID_ARGUMENT",
      "E_SDK_PAYLOAD_TOO_LARGE",
      "E_SDK_QUEUE_FULL",
      "E_SDK_SESSION_FAILED",
      "E_SDK_STORAGE_FAILED",
      "E_SDK_IDENTITY_FAILED",
      "E_SDK_NO_RELAY_AVAILABLE",
      "E_SDK_STORAGE_NOT_EMPTY",
      "E_SDK_UNKNOWN_DELIVERY",
      "E_SDK_DELIVERY_TERMINAL",
      "E_SDK_CLIENT_STOPPED",
      "E_SDK_INBOUND_INVALID",
      "E_SDK_INTERNAL",
      "E_SDK_UNKNOWN_CODE",
      "E_SDK_INVALID_CONFIG",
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
      "E_SDK_INVALID_ARGUMENT",
      "E_SDK_PAYLOAD_TOO_LARGE",
      "E_SDK_QUEUE_FULL",
      "E_SDK_SESSION_FAILED",
      "E_SDK_STORAGE_FAILED",
      "E_SDK_IDENTITY_FAILED",
      "E_SDK_NO_RELAY_AVAILABLE",
      "E_SDK_STORAGE_NOT_EMPTY",
      "E_SDK_UNKNOWN_DELIVERY",
      "E_SDK_DELIVERY_TERMINAL",
      "E_SDK_CLIENT_STOPPED",
      "E_SDK_INBOUND_INVALID",
      "E_SDK_INTERNAL",
      "E_SDK_UNKNOWN_CODE",
      "E_SDK_INVALID_CONFIG",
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
  }
}
```
<!-- styx-m3-delivery-layer-json:v1:end -->

## 13. Conformance

Conforming implementations and tests of the cards in §9 demonstrate at least: a failed `put` followed by a cleanup `remove` that returns `false`, with the original `send` failure result and no residual item or event; a `RECIPIENT_RECEIPT` item accepted by one relay while another hangs, with the hung relay `TIMED_OUT` at the attempt timeout; an injected clock advanced past `perRelayTimeoutMs` while a valid first signing call is still pending within its host port-call timeout, with no attempt timeout, retry or `TIMED_OUT` before the signature and the attempt then publishing the signed event; `shutdown()` with a never-settling `put`, a never-settling `sign` and a never-settling cleanup `update`, each resolved by its host port-call timeout, with `shutdown()` resolving; every parameter bound and default of §3, including rejection of each out-of-bound value with `E_SDK_INVALID_CONFIG`; the exact `delay(n, u)` values for `u = 0` and `u = 2^32 − 1` at every `n` from 1 to 9; no attempt beyond `maxAttempts` and no attempt starting at or after `deadlineAt`; unknown `code`, `state` and `outcome` values from a port, in a method result, an item and inbound processing; a stalled handshake reported `TIMED_OUT`; the deadline, attempt-timeout and `start()` backstops with a clock whose timers never fire, including a slow `put` followed by a slow `remove` and a slow `seal` followed by a slow `remove`; no success state or attempt recorded at or after `deadlineAt`, including for a late receipt; the port-call timeout equal to `floor(perRelayTimeoutMs / 2)`; one event for an item whose deadline passed during `seal`; a hung relay reported `TIMED_OUT` also after the item became terminal by success, `cancel`, deadline or fault; identical event bytes across retransmissions; per-relay outcomes for each `OK true`, `OK false`, no answer and unconnected case; a never-answering relay that does not delay another relay's `ACCEPTED`; no `RelayPool` reconnection timer after a dropped connection; pool replacement after loss with no open socket left after `shutdown()` when an old socket's close arrives late; `cancel` with a failing and with a slow storage write; `shutdown()` during a `send`, a signing call and a `start()` in progress, with every admitted item reported `LOST_ON_SHUTDOWN` at the call and no publication or port call other than cleanup and the owed-receipt drain of §7.2 after it; inbound rejection of each validation step of §7.1; duplicate suppression within the window; a receipt that arrives before relay acceptance; no transition outside `transitionsUsed`; and no open connection, subscription or timer after `shutdown()`.

Conformance of the owed-receipt drain also demonstrates a shutdown from `MESSAGE_RECEIVED` over two loopback relays reaching the sender's `RECIPIENT_RECEIPT_RECEIVED`, a held signature published once within the drain bound, a never-settling signature abandoned at that bound, an out-of-set signing return discarded before `STOPPED`, the owed set plus the one reserved in-flight delivery, S6 with no attempt or timer before and after freeze and no send after disposal starts, and every `LOST_ON_SHUTDOWN` listener before timer cleanup and every drained socket write before its `close()`.

Conformance of catch-up demonstrates the three default-timing open-socket stalls (reply 2, first inbound event and lost initial EOSE), recovery and recipient acknowledgement within 22 seconds, per-relay local-clock/EOSE cursors with earliest outstanding issue time and no cursor from EVENT fields, re-requests with or without `since`, replacement filters, unchanged duplicate suppression before `session.open`, and the catch-up timer inert from shutdown step (1) and cleared in step (4).

A conforming validator of the record in §12 applies the two profile rules of §3: a direct parameter by its minimum, maximum and default with the historical cross-field rule, and a Tor parameter by its own bounds, its mandatory-with-no-default marker and the three Tor constraints, without applying the direct-profile cross-field rule to a Tor configuration. It rejects: an unknown or missing field; a duplicate key; a bound that is not finite or a default outside its bounds; a `maxAttempts` maximum above 10 or a `deadlineMs` maximum above 600 000; a `deadlineMs` minimum below the `perRelayTimeoutMs` maximum; a transition not allowed by the interface; a code or last code outside the interface's closed set; a relay outcome outside the interface's list; retransmission after acceptance; a receipt that implies relay acceptance, opening or reading; outbound self-verification; a normative wire format; an import outside interface §9; and any `outerBounds` value different from the one above.

M3-INVITE conformance additionally exercises the full #525 loopback flow and refusals, optional port groups and four closed codes, faulty-port Model B cases, selection and accepted indices, unchanged delivery behavior, host-time deadline, ordered shutdown of independent sets, and the unchanged real engine/WASM with exported-secret equality, round trips, refused credential/Welcome and fresh-state retry. #525 and #400/6544668029 authorize only the enumerated amendments; these 0.3.0 bytes need later exact-head output ratification. O-SCEN3/C-PREV historical pins and the complete prospective CATCHUP view remain unchanged.

Conformance of M3-OUTBOX-ROBUSTNESS demonstrates: a `put` that throws, rejects, returns `false`, returns an unknown code or never settles is never followed by `seal`, so 1 024 such failures leave the next message sealed at the next session generation and still opened; a seal fault after a successful `put` takes the one `remove` and leaves no item; the record that `put` stores has `ciphertext` `null`, and the first `IN_FLIGHT` write of an ordinary admission carries the sealed bytes, while a first transition that is terminal writes `ciphertext` `null` as for every terminal record; `createdAt` and `deadlineAt` are taken after `put`, so a slow `put` does not shorten the deadline; a `put` that settles after its port-call timeout and after the cleanup `remove`, whether it resolves or rejects after writing, is followed by one more `remove` that leaves the storage port empty, with no further event or result change; a `put` that settles within its bound takes no second `remove`; a late `put` that settles after `shutdown()` was called takes no further port call; a late `put` that settles while the cleanup `remove` is still in progress removed again only after that `remove` has settled, also when it settles after its own port-call timeout; `shutdown()` while a `put` or `seal` is in progress reporting the stored item `LOST_ON_SHUTDOWN`, without a seal after a held `put`; and `shutdown()` re-entered from the clock port at step 3 storing nothing and at step 5 reporting the stored item `LOST_ON_SHUTDOWN`, never sealing. Scenario records pinned to earlier bytes cite the deadline arming as §4.2 step 4; in these bytes it is step 5, with the same synchronous arming at the admission reading. These amendments change no entry point, method, code, state, transition, event, port method, outer bound, import, `SDK_INTERFACE_VERSION` or `SDK_WIRE_VERSION`; their bytes need a separate exact-head owner output ratification.

Conformance of M3-INBOUND-ROBUSTNESS demonstrates: an inbound `content` of more than 349 528 characters discarded with `E_SDK_INBOUND_INVALID` before decoding and without `session.open`, and one of exactly 349 528 characters still opened; a tag list longer than four and a tag longer than two refused without reading their further elements; a valid receipt frame that arrives while an earlier owed receipt's signature is held acknowledged before that signature settles, with the next admitted open waiting for it, the held receipt published once afterwards and the owed-receipt drain unchanged; repeated copies of one wrap, and copies re-signed under the same wrap key, unwrapped once while the genuine Welcome is still reached; the same content under a different wrap key never suppressing the genuine wrap; at most 1 024 unexamined candidates kept while an unwrap is in progress; and a KeyPackage dated more than 600 seconds ahead never selected, while one within that bound remains the newest valid choice. These amendments change no entry point, method, code, state, transition, event, port method, outer bound, import or `SDK_WIRE_VERSION`; their bytes need a separate exact-head owner output ratification.

Conformance of M3-ROBUSTNESS-LOW demonstrates: a Welcome is not joined when the reading before join is at or after the expiration of the KeyPackage it names, whether the acceptance began after that expiration, at it, or before it with the Welcome arriving later, and also when that reading is exactly the expiration, and `acceptInvite` then ends with `E_SDK_INVITE_TIMEOUT` with no `joinSession`; a Welcome read before the expiration is still joined. It also fixes the declared limits: a relay whose newer KeyPackage and EOSE arrive within the fetch wait makes that KeyPackage the choice, while a relay silent for the whole wait, or answering after it, does not; an authentic Welcome refused by `joinSession` ends the acceptance with `E_SDK_SESSION_FAILED` and a later valid one is not examined; a failed `startSession` is `E_SDK_SESSION_FAILED` with no further session call and nothing published; after a failed open a copy of the same message from a second relay is not opened again while a fresh message still is; and `start()` reads every listed record with the same work after one `storage.list` call, for 100 and 10 000 records, still returning `E_SDK_UNKNOWN_CODE` for an out-of-set value in the last of 10 000, also when the first record is malformed. These amendments change no entry point, method, code, state, transition, event, port method, outer bound, import, `SDK_INTERFACE_VERSION` or `SDK_WIRE_VERSION`; their bytes need a separate exact-head owner output ratification.

Conformance of M3-RECEIVE-1, with deterministic fake ports, demonstrates: without `ports.receiveState`, the unchanged 0.3.1 behaviour plus `eventId`, including the declared H17 limit; with it, recovery across two client instances at every kill point a fake port can express, with no staged event lost and no committed id opened again; the cursor barrier under slow `stage`, cross-relay duplicates, queue overflow followed by a clean `EOSE`, late `EOSE` of an older pool, re-requests on one pool, pool replacement and invitations; admission of a once-unknown sender on a later replay, and 10 000 valid events from unknown keys leaving the durable state unchanged and never opened; the clock-skew rule; capacity, conflict and failure paths that delete nothing and never enable the path without the port; the acknowledgement lifecycle, including an acknowledgement inside the listener; and the in-run retry budget of §7.4 step 5.

Conformance of M3-INVITE-WAITS demonstrates, with an in-process WebSocket double: an `EOSE` from a relay whose connection was lost before the end of the operation's connection phase, and one from a relay whose connection opened only after it, does not end the KeyPackage fetch, and a valid KeyPackage that a relay counted connected at the phase end sends within the wait is chosen; the fetch ends before its bound once every counted relay has sent `EOSE`, and a counted relay that stays silent does not contribute; `publishKeyPackage` and `invite` end at the first `ACCEPTED` and report only the relays accepting by then, while a refusal alone does not end the publication and no acceptance before the attempt timeout is `E_SDK_PUBLISH_NOT_ACCEPTED`; S9 is called once at the phase end with exactly the counted relay indices, not at all without a connected relay, and a throwing observer changes nothing.

Conformance of M3-RECEIVE-LIMITS demonstrates: a frame whose cost exceeds the frame maximum not retained, and nothing queued by a stop re-entered from the cost walk, its marker discarded with `E_SDK_INBOUND_INVALID` in arrival order, including a valid event in a frame carrying a large, deeply nested or self-referencing extra element, and with `ports.receiveState` accounted at once as invalid, or as a failure when only the frame's other elements exceed the bound, but as a dropped frame (a failure) when its marker does not fit the retained total; an oversized `content` still discarded with `E_SDK_INBOUND_INVALID` in arrival order, also far over the frame maximum; maximal valid message frames, of exactly 349 528 characters of `content`, filling the retained total while validation is held, the next one refused, a small frame still admitted beside them, and after their processing the refused frames admitted on a replay and a fresh batch admitted exactly as the first; waiting messages keeping their charge until their open starts; discarded, duplicate and receipt frames releasing theirs; with `ports.receiveState`, 4 096 distinct failed ids all later accounted letting the next `EOSE` commit, while one more blocks cursor commits for that relay for the rest of the run, also after valid replays, a clean later request and `EOSE`, the other relay still committing; one million issue notices without `EOSE` keeping memory constant, with the earliest issue time, the first of equal ones, still committed and the invitation rule unchanged; a `receiveOutcome` that is a number, `null`, `undefined`, a boolean or an object reported as `E_SDK_UNKNOWN_CODE` with the entry still `PENDING`; an `OK` frame of three or five elements, or with a fourth element that is not a string, leaving the relay `PENDING` until `TIMED_OUT` while a later exact frame still settles it; a periodic re-request whose issue notice finds the cursor in the future sent without `since`, with `RECEIVE_STATE_CLOCK_SKEW`, and no re-request sent when its `healthCheck()` or issue notice freezes or disposes the relay set; an event with a non-enumerable or symbol eighth own key refused with `E_SDK_INBOUND_INVALID`; and, unchanged, the 0.3.1 inbound path reading each of the five codes added in interface 0.4.0 as `E_SDK_UNKNOWN_CODE` (interface §5.3).

Conformance of the Tor profile demonstrates: a Tor configuration that omits any of the four timing
fields, or that violates any of the three cross-field constraints, is rejected at creation with zero
attempts started, while the direct profile keeps its ranges, its defaults and the absence of those
constraints; each attempt is attributed to the phase in which it started, so an initial-phase failure
reported during operation leaves the operational counter at zero; a structural factory refusal
exhausts the endpoint's budget in any phase; an explicit relay-class cause resets the counter and the
terminality and an unknown cause neither increments nor resets them, so the three named sequences
give one, three and a reset respectively; `onAttemptSettled` applies the historical decision whenever
at least one endpoint is not exhausted at the current check, stops under containment with no new code
or transition, and reaches `FAILED_NOT_ACCEPTED` with `E_SDK_TRANSPORT_UNAVAILABLE` only when the same
delivery is still in flight without acceptances, the clock reading is valid and before the deadline,
and every endpoint is still exhausted, even with attempts and deadline remaining; the third transport
loss alone neither makes a delivery terminal nor advances its attempt; no attempt is suspended and no
terminal delivery is resurrected by a later useful opening; the freeze and dispose order is cancel,
close, await the confirmation or `L`, dispose, with zero `REQ` frames after either and with the guard
executed immediately before every socket send including the drain; and every ordinary supervision
step in the Tor profile is bounded by a host backstop of the same delay.

This version adds the Tor-profile parameters, the deadline margin `W`, the cleanup limit `L` and the
cleanup reserve `R_clean` of §3, the transport-budget rules of §4.3 and §4.7, the cause channel, endpoint
outcome and aggregation of §5.2, the fail-closed obligations and the send guard of §5.3, the host-timer
rule of §5.2, the containment and durable-receive clauses of §7.4, the corresponding entries of the
§12 record and this paragraph, under its own scope extension and its exact-contract approval on the
lane's act record. It changes no
entry point, configuration field, method, result code, delivery state, transition, relay outcome,
public event kind or field, port method, outer bound, import, `SDK_INTERFACE_VERSION` or
`SDK_WIRE_VERSION` that this document already fixes, and every direct-profile default and range stays
as it is. These bytes remain output candidates until separately exact-head hash-ratified.

## 14. Authority and ratification

This contract implements card `C-DLV` of the M3 scope record (Issue #400 comment `5950987413`) under the owner act in Issue #400, on base `m3/integration` at `12e6570fa2588999c30d33203f0e8f687a46448c`, which contains the ratified `C-SDK` document. Its only file is `docs/architecture/m3/delivery-layer.md`.

The final file SHA-256 must be owner hash-ratified by a `styx-m3-ratification:v1` comment on #400 that names the author model vendor and the reviewer model vendor. Any byte change voids that ratification. Removing this file fully rolls back `C-DLV`; no code, dependency or persisted bytes are introduced.

M3-RECEIVE-1 (contract #557, shared normative source #556) amends §2, §3, §5.1, §5.4, §6 (interface version only), §7.1, §7.2, the new §7.4, §8, §9, §11, §12 and §13 under the scope extension #400/6629916795 and its exact-contract approval. These bytes remain output candidates until separately exact-head hash-ratified.

M3-INVITE-WAITS amends §5.5 and §13 under its own scope extension on #400 and its exact-contract approval, as a clarification of the existing fetch and publication rules (the §12 record is unchanged). These bytes remain output candidates until separately exact-head hash-ratified.

M3-RECEIVE-LIMITS amends §1, §3, §5.3, §5.4, §7.1, §7.4, §11, §12 and §13 under its own scope extension on #400 and its exact-contract approval: internal inbound cost bounds, a bound on the barrier's failed ids, a single kept outstanding request per pool, the exact `OK` frame, the filter of a re-request, the own keys of an inbound event and out-of-set outcomes of any type. It changes no entry point, configuration field, method, result code, delivery state, transition, relay outcome, public event kind or field, port method, outer bound, import, `SDK_INTERFACE_VERSION`, `SDK_WIRE_VERSION` or C-SDK byte. These bytes remain output candidates until separately exact-head hash-ratified.

M3-RECEIVE-3 amends only the `sdkInterfaceDoc` hash of the §12 record and this section, under its own scope extension on #400 and its exact-contract approval: the record names the C-SDK bytes as amended by M3-RECEIVE-2 (#571), which changed only C-SDK §9, the `imports` entry of its record and its authority section. Apart from that hash and this paragraph it changes no byte of this document. These bytes remain output candidates until separately exact-head hash-ratified.
