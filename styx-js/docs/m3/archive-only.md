# G3 managed archive-only containment

Every generic persisted MLS open, including an orderly/current checkpoint, is
`ARCHIVE_ONLY`. `MlsEngine.restore` validates identity/group metadata and returns
frozen facades with copied public data and no raw engine/provider/group/signer.
Crypto, decrypt/export, KeyPackage, start/join, raw getters and borrowed prototype
entrypoints refuse with `RECOVERY_REQUIRED` before payload access or crypto effects.
The policy registry is module-private, monotonic and keyed by object identity;
`linkContainment(wrapper, source)` propagates later revocation without granting authority.

`MlsEngine.create` supplies fresh authority for one runtime. `validateWelcome`
and `previewApplication` are synchronous confined copies of that current live engine.
They accept no serialized activation state and return no handles. Candidate bytes
remain data. The reference adapter durably commits a candidate, reapplies it on
the original live engine and compares states; mismatch/fault contains the runtime.
There is no generic trusted restore, activation token or transition back to live.

Only the reference adapter's first `mode: create` load retains its original fresh
engine. `mode: open`, repeated load and uncertain-write recovery revoke both ports
before persisted bytes are used. Authentication, wrong-key/corruption checks,
archive plaintext and checked metadata remain available. Pending ciphertext and owed
receipts remain unprocessed. No encrypted snapshot, ack, cursor or receiptDone is
written after reopening; diagnostics return copied serialized bytes, never an engine.

Managed SDK clients and internal wrappers depend on the actual port identities.
Public send/publishKeyPackage/invite/acceptInvite return `E_SDK_SESSION_FAILED`;
best-effort receipts, including independent paths, loaded receiptsDue and shutdown,
produce no output and do not consume the obligation. Every emission path rechecks
after awaited/untrusted work before its next crypto, RNG, signer or output effect.
A new client, signer or wrapper must not clear revocation. Existing versions,
enumerations, envelopes and persisted schemas stay unchanged.

Independent caller-owned ports are trusted caller implementations outside this
attested capability boundary. A flag, callback, current backup, valid hash or
successful authentication does not establish freshness. Such ports must enforce
this policy themselves and propagate managed revocation; ports hiding persisted
state or retaining raw/provider/signing handles are not qualified by SDK tests.

Existing persisted formats carry no independently verified case/attempt/bytes/expiry
replay authority. Persisted ciphertext, flags, digests, decrypted snapshots and
receiptsDue cannot authorize a new outer or full-envelope replay. The positive retry
case is only an already-constructed complete event retained by an existing live
in-memory delivery attempt: identical bytes, no new MLS encryption, nonce, timestamp,
signature or receipt, subject to the existing attempt and expiry checks.

Containment does not detect rollback, physically revoke backup secrets, repair nonce
reuse, fence clones or qualify whole-runtime/RNG rollback. Independent raw WASM
imports, malicious same-realm code and retained handles remain possible bypasses.
Historical raw fixtures remain historical evidence. The product remains experimental;
this change provides no new readiness or sensitive-use claim.
