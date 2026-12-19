# Scenario `restartRecovery` — managed archive containment after stop, restart and crash

The schema and timeline/kill-point inventory remain v1. G3 explicitly removes ordinary
cross-restart MLS liveness for the shipped managed receiver. Existing archived data remain
persistent; this record makes no passing `crossRestart` liveness claim.

<!-- styx-m3-scenario:v1:start -->
```json
{
  "schema": "styx-m3-scenario/v1",
  "closed": true,
  "scenarioId": "restartRecovery",
  "purposeItem": "restartRecovery",
  "title": "With ports.receiveState over the managed reference receiver, restart preserves archived data and denies MLS processing and emission; no ordinary trusted resume",
  "harnessScenarios": [
    "referenceReceiver"
  ],
  "contracts": {
    "sdkInterface": {
      "path": "docs/architecture/m3/sdk-interface.md",
      "sha256": "1a92d4988256dccff5158ca5d36783a2c801afc0b23c04a39b31acd582766a88"
    },
    "deliveryLayer": {
      "path": "docs/architecture/m3/delivery-layer.md",
      "sha256": "64015baaf33779a3640d6a64dfa2278a493af8028a232001d06ae9510f768c18"
    }
  },
  "clauses": [
    "C-SDK \u00a72",
    "C-SDK \u00a74.2",
    "C-SDK \u00a77.1",
    "C-SDK \u00a78.2",
    "C-SDK \u00a78.5",
    "C-SDK \u00a79",
    "C-DLV \u00a75.4",
    "C-DLV \u00a77.4"
  ],
  "nonClaims": {
    "exactlyOnce": false,
    "ordering": false,
    "crossRestart": false,
    "unboundedRetransmission": false,
    "relayAcceptanceDistinctFromReceipt": true,
    "receiptProvesReading": false,
    "receiptProvesOpening": false,
    "newCryptography": false,
    "normativeWireFormat": false,
    "publicRelay": false,
    "personReadMessage": false,
    "durablePersistence": true,
    "metadataProtection": false
  },
  "durableReceive": {
    "requires": "ports.receiveState with fresh live runtime authority; persisted reopen is ARCHIVE_ONLY under G3",
    "kinds": [
      4741
    ],
    "stagedEventRecoverableAcrossRestartAndCrash": false,
    "committedIdOpenedAgain": false,
    "redeliveredUntilAcknowledged": false,
    "beforeStage": "relay-dependent",
    "outboundResume": false,
    "completeness": false,
    "globalOrdering": false,
    "exactlyOnceApplicationEffect": false,
    "verifiedBySdk": false
  },
  "declaredLimits": {
    "archiveRollbackDetected": false,
    "secureErase": false,
    "keyRotation": false
  },
  "timelines": [
    {
      "id": "killAtEveryWritePoint",
      "harness": "referenceReceiver",
      "preconditions": [
        "The sender and the recipient each use an SDK client whose ports.session and ports.receiveState are the reference receiver of their own archive, with the real MLS engine and the immutable vendored WASM.",
        "The recipient creates and joins fresh authority inside the process that will be killed. No live capability originates from persisted state.",
        "One loopback relay on 127.0.0.1 with an ephemeral port stores every event and serves stored matches on each new subscription; it is the only relay of both clients.",
        "Each process uses the injected clock held during port calls; every oracle wait is event-driven. The sender clock is held while recipient processes run. A final 50 ms pause is independent of the invariants.",
        "One execution of the timeline is one kill point: every rewrite operation of the reference receiver at every named write step, and openCandidate, each in a fresh pair of archives; the n-th rewrite is the first for seal and commitCursor and the first, second or third for the others, by repetition."
      ],
      "clauses": [
        "C-DLV \u00a75.4",
        "C-DLV \u00a77.4",
        "C-SDK \u00a72",
        "C-SDK \u00a74.2",
        "C-SDK \u00a77.1",
        "C-SDK \u00a78.2",
        "C-SDK \u00a78.5",
        "C-SDK \u00a79"
      ],
      "setup": {
        "sender": "alice",
        "recipient": "bob",
        "relays": 1,
        "messages": 3,
        "payloads": [
          "m0",
          "m1",
          "m2"
        ],
        "receiptMode": "RECIPIENT_RECEIPT"
      },
      "runs": [
        {
          "run": "prepare",
          "process": "same",
          "kind": "setup",
          "detail": "The sender starts fresh. The killed recipient process creates its own archive and live authority, publishes only its KeyPackage to the loopback fixture coordinator and joins the returned Welcome. The sender then sends m0, m1 and m2.",
          "checks": [
            "C-SDK \u00a78.2",
            "C-SDK \u00a79"
          ]
        },
        {
          "run": "killed",
          "process": "separate",
          "kind": "kill",
          "detail": "The fresh recipient is stopped with SIGKILL at every unchanged snapshot rewrite step or inside openCandidate. All pre-kill provider and durable operations retain their original ordering and candidate checks.",
          "checks": [
            "C-SDK \u00a78.5",
            "C-DLV \u00a77.4"
          ]
        },
        {
          "run": "recovered",
          "process": "separate",
          "kind": "restart",
          "detail": "A new process opens ARCHIVE_ONLY. It reads staged/ready/acknowledged/owed metadata and archived plaintext, performs no pending MLS processing or encrypted writes, and refuses send with E_SDK_SESSION_FAILED.",
          "checks": [
            "C-SDK \u00a77.1",
            "C-SDK \u00a78.5",
            "C-DLV \u00a77.4",
            "C-SDK \u00a74.2"
          ]
        },
        {
          "run": "replied",
          "process": "separate",
          "kind": "restart",
          "detail": "A further process opens the same archive and verifies identical archive state and refusal of a reply. No restored-state ciphertext or fresh receipt is emitted.",
          "checks": [
            "C-SDK \u00a78.2",
            "C-SDK \u00a78.5"
          ]
        },
        {
          "run": "judged",
          "process": "same",
          "kind": "verify",
          "detail": "The joint oracle checks every reached kill point, staged durability, commit-before-delivery order, persisted candidate/provider equivalence across rename, retained acknowledgements and receipt obligations, and byte-identical encrypted archive after both restarts.",
          "checks": [
            "C-SDK \u00a78.5",
            "C-DLV \u00a75.4"
          ]
        }
      ],
      "killPoints": {
        "operations": [
          "stage",
          "commit",
          "ack",
          "receiptDone",
          "commitCursor",
          "seal"
        ],
        "steps": [
          "temp-create",
          "temp-write",
          "temp-fsync",
          "temp-close",
          "rename",
          "directory-fsync",
          "reported"
        ],
        "openCandidate": true
      },
      "invariants": [
        {
          "id": "killPointReached",
          "holds": true,
          "checks": [
            "C-SDK \u00a78.5"
          ],
          "detail": "The killed process stops by SIGKILL exactly at the declared point, and the two later processes end normally."
        },
        {
          "id": "stagedNotLost",
          "holds": true,
          "checks": [
            "C-SDK \u00a72",
            "C-SDK \u00a78.5"
          ],
          "detail": "Every stage that returned in the killed process is in the seen set that load returns after the restart."
        },
        {
          "id": "committedNotOpenedAgain",
          "holds": true,
          "checks": [
            "C-SDK \u00a78.2",
            "C-SDK \u00a78.5"
          ],
          "detail": "No event id durably committed before the restart reaches openCandidate in a later process."
        },
        {
          "id": "everyMessageDeliveredWithPayload",
          "holds": false,
          "checks": [
            "C-SDK \u00a77.1"
          ],
          "detail": "Interrupted pending traffic is not processed after restart. Only pre-kill live deliveries have their expected payload and a preceding durable commit."
        },
        {
          "id": "noDeliveryAfterAcknowledgement",
          "holds": true,
          "checks": [
            "C-SDK \u00a74.2",
            "C-SDK \u00a77.1"
          ],
          "detail": "Once an acknowledgement of an id has returned success, that id never reaches a listener again."
        },
        {
          "id": "finalStateSettled",
          "holds": false,
          "checks": [
            "C-SDK \u00a78.5",
            "C-DLV \u00a75.4"
          ],
          "detail": "Pending, ready and owed entries may remain in the archive; restart does not consume them or commit a new cursor."
        },
        {
          "id": "recoveredStateSealsToPeer",
          "holds": false,
          "checks": [
            "C-SDK \u00a78.2"
          ],
          "detail": "Recovered state cannot seal to the peer. Public send returns E_SDK_SESSION_FAILED before output effects."
        },
        {
          "id": "checkpointNotBehind",
          "holds": true,
          "checks": [
            "C-SDK \u00a78.2",
            "C-SDK \u00a78.5"
          ],
          "detail": "The serialized archive provider state equals the last candidate/checkpoint known to have crossed rename in the live killed process; denial alone is not the checkpoint oracle."
        },
        {
          "id": "receiptsReachSender",
          "holds": false,
          "checks": [
            "C-DLV \u00a77.4"
          ],
          "detail": "Only receipts completed before the kill may reach the sender. Obligations interrupted by the kill remain archived and cannot emit after restart."
        }
      ],
      "expectedEvents": [
        "Only live pre-kill MESSAGE_RECEIVED events follow their durable application commit.",
        "Every post-restart send is E_SDK_SESSION_FAILED; archive/plaintext metadata remain readable."
      ],
      "notEmitted": [
        "No post-restart openCandidate, new ciphertext, encrypted write, outer event, receipt or receiptDone.",
        "No application delivery from an uncommitted candidate."
      ]
    },
    {
      "id": "uncertainCommitResolved",
      "harness": "referenceReceiver",
      "preconditions": [
        "The sender and the recipient use SDK clients over their own reference receivers in one process, joined in one MLS 1:1 group through the session ports, with one loopback relay on 127.0.0.1 and an ephemeral port.",
        "The recipient's commit port is wrapped: the first commit is passed to the reference receiver and then throws, and the second throws without reaching it; every later commit is passed unchanged.",
        "The recipient's resolve port records each answer and, at once after it, calls resolve twice more with the same operation id and reads the snapshot file's SHA-256 and the receiver's write count before and after.",
        "The recipient's listener acknowledges each message it receives; the sender's clock port is held for the whole timeline, and every wait is a wait for an event."
      ],
      "clauses": [
        "C-DLV \u00a75.4",
        "C-DLV \u00a77.4",
        "C-SDK \u00a74.2",
        "C-SDK \u00a77.1",
        "C-SDK \u00a78.5"
      ],
      "setup": {
        "sender": "alice",
        "recipient": "bob",
        "relays": 1,
        "messages": 2,
        "payloads": [
          "first",
          "second"
        ],
        "receiptMode": "RECIPIENT_RECEIPT"
      },
      "runs": [
        {
          "run": "prepare",
          "process": "same",
          "kind": "setup",
          "detail": "The two archives are created and joined, both clients start, and the sender sends the first message; the second is sent after the first has been acknowledged.",
          "checks": [
            "C-SDK \u00a78.5"
          ]
        },
        {
          "run": "lostResult",
          "process": "same",
          "kind": "fault",
          "detail": "The first commit takes effect in the reference receiver, but its result does not reach the SDK: the wrapper throws after the write returned, which is an uncertain result. The SDK pauses the receive state and calls resolve at once.",
          "checks": [
            "C-SDK \u00a78.5"
          ]
        },
        {
          "run": "neverWritten",
          "process": "same",
          "kind": "fault",
          "detail": "The second commit never reaches the reference receiver and throws as well. The SDK pauses and calls resolve; after the aborted answer the same commit is presented to the receiver late, and is refused.",
          "checks": [
            "C-SDK \u00a78.5"
          ]
        },
        {
          "run": "retried",
          "process": "same",
          "kind": "verify",
          "detail": "The entry of the second message stays PENDING; the periodic pass retries it after its budget renews, the retry commits and the listener receives and acknowledges the message.",
          "checks": [
            "C-DLV \u00a77.4",
            "C-SDK \u00a77.1",
            "C-SDK \u00a74.2"
          ]
        },
        {
          "run": "restarted",
          "process": "same",
          "kind": "restart",
          "detail": "A new receiver/client opens ARCHIVE_ONLY. It reads the acknowledged entries and emits no MLS input or fresh output; no cursor commit is attempted.",
          "checks": [
            "C-DLV \u00a75.4",
            "C-SDK \u00a78.5"
          ]
        }
      ],
      "killPoints": {
        "operations": [],
        "steps": [],
        "openCandidate": false
      },
      "invariants": [
        {
          "id": "resolveAnswersCommitted",
          "holds": true,
          "checks": [
            "C-SDK \u00a78.5"
          ],
          "detail": "resolve of the first commit answers committed with that commit's exact application result and payload."
        },
        {
          "id": "resolveAnswersAborted",
          "holds": true,
          "checks": [
            "C-SDK \u00a78.5"
          ],
          "detail": "resolve of the second commit, which never reached the receiver, answers aborted."
        },
        {
          "id": "resolveRepeatable",
          "holds": true,
          "checks": [
            "C-SDK \u00a78.5"
          ],
          "detail": "The two further calls of resolve made at once after each answer, with the same operation id, return the same answer."
        },
        {
          "id": "resolveWritesNothing",
          "holds": true,
          "checks": [
            "C-SDK \u00a78.5"
          ],
          "detail": "Across every resolve call the snapshot file keeps the same SHA-256 and the receiver's write count does not change: resolve is read-only."
        },
        {
          "id": "abortedCommitNeverTakesEffect",
          "holds": true,
          "checks": [
            "C-SDK \u00a78.5"
          ],
          "detail": "The late arrival of the aborted commit is refused with E_SDK_RECEIVE_STATE_FAILED and changes neither the snapshot file nor the write count."
        },
        {
          "id": "eachMessageDeliveredOnce",
          "holds": true,
          "checks": [
            "C-SDK \u00a74.2",
            "C-SDK \u00a77.1"
          ],
          "detail": "In this run each message reaches the listener once and its acknowledgement succeeds."
        },
        {
          "id": "committedNotOpenedAgain",
          "holds": true,
          "checks": [
            "C-DLV \u00a75.4",
            "C-SDK \u00a78.5"
          ],
          "detail": "After the restart neither message reaches openCandidate or the listener again, and the loaded state holds both ids as acknowledged with nothing PENDING."
        }
      ],
      "expectedEvents": [
        "MESSAGE_RECEIVED for the first message after resolve answered committed, and for the second after its retry committed.",
        "acknowledgeMessage returns success for both messages, each after its MESSAGE_RECEIVED."
      ],
      "notEmitted": [
        "No second commit of the first message and no commit of the second under the operation id that resolve answered aborted.",
        "No MESSAGE_RECEIVED and no openCandidate of either message after the restart."
      ]
    },
    {
      "id": "archiveRollbackUndetected",
      "harness": "referenceReceiver",
      "preconditions": [
        "The sender and the recipient use SDK clients over their own reference receivers in one process, joined in one MLS 1:1 group through the session ports, with one loopback relay on 127.0.0.1 and an ephemeral port.",
        "The reference receiver declares that it has no rollback protection: replacing the archive with an older copy of itself is not detected, and acknowledged payloads may reappear.",
        "The older copy is the snapshot file as it was after the message was committed and before it was acknowledged; it is written back over the authoritative file between two runs, and every wait is a wait for an event."
      ],
      "clauses": [
        "C-SDK \u00a74.2",
        "C-SDK \u00a77.1",
        "C-SDK \u00a78.5"
      ],
      "setup": {
        "sender": "alice",
        "recipient": "bob",
        "relays": 1,
        "messages": 1,
        "payloads": [
          "kept"
        ],
        "receiptMode": "RECIPIENT_RECEIPT"
      },
      "runs": [
        {
          "run": "prepare",
          "process": "same",
          "kind": "setup",
          "detail": "Fresh live parties join and deliver the message. A snapshot is kept after commit and before acknowledgement while the same authority remains live.",
          "checks": [
            "C-SDK \u00a77.1",
            "C-SDK \u00a78.5"
          ]
        },
        {
          "run": "acknowledged",
          "process": "same",
          "kind": "verify",
          "detail": "The original live recipient acknowledges the message and durably removes its active plaintext. No persisted state is reactivated.",
          "checks": [
            "C-SDK \u00a74.2",
            "C-SDK \u00a77.1"
          ]
        },
        {
          "run": "readAfterAck",
          "process": "same",
          "kind": "verify",
          "detail": "A fresh receiver instance loads the archive: the id is acknowledged and its payload is in no READY or PENDING entry.",
          "checks": [
            "C-SDK \u00a78.5"
          ]
        },
        {
          "run": "restored",
          "process": "same",
          "kind": "restore",
          "detail": "The kept copy is written over the authoritative snapshot file, as a backup restore or a file-system snapshot would do.",
          "checks": [
            "C-SDK \u00a78.5"
          ]
        },
        {
          "run": "reopened",
          "process": "same",
          "kind": "restart",
          "detail": "The older snapshot opens ARCHIVE_ONLY. Archived plaintext reappears without MLS decryption; no receipt, ack, new outer or reply is permitted.",
          "checks": [
            "C-SDK \u00a77.1",
            "C-SDK \u00a78.5"
          ]
        }
      ],
      "killPoints": {
        "operations": [],
        "steps": [],
        "openCandidate": false
      },
      "invariants": [
        {
          "id": "payloadAbsentAfterAcknowledgement",
          "holds": true,
          "checks": [
            "C-SDK \u00a78.5"
          ],
          "detail": "After the acknowledgement the payload leaves the active state and every later load of the current archive."
        },
        {
          "id": "archiveRollbackDetected",
          "holds": false,
          "checks": [
            "C-SDK \u00a78.5"
          ],
          "detail": "The restored older copy loads like any other archive and start succeeds: the replacement is not detected, a declared limit of the reference receiver."
        },
        {
          "id": "acknowledgedPayloadReappears",
          "holds": true,
          "checks": [
            "C-SDK \u00a77.1",
            "C-SDK \u00a78.5"
          ],
          "detail": "The acknowledged plaintext is readable from the restored older archive. This archive-only observation grants no live authority or freshness."
        }
      ],
      "expectedEvents": [
        "Live MESSAGE_RECEIVED before acknowledgement; archived plaintext readable after the older snapshot is reopened.",
        "The reopened client refuses emission with E_SDK_SESSION_FAILED."
      ],
      "notEmitted": [
        "No refusal of the restored archive at load and no RECEIVE_STATE_FAILED in the run that opens it: the replacement is not detected.",
        "No claim that the payload was erased from the medium: an older copy of the archive still holds it."
      ]
    }
  ]
}
```
<!-- styx-m3-scenario:v1:end -->

The killed process creates its own fresh authority before exercising all original write
and candidate kill points. Subsequent opens are `ARCHIVE_ONLY`: metadata and archived
plaintext remain accessible, pending input and owed receipts stay unprocessed. Successful
live writes retain the storage authentication, ordering, generation and candidate/provider
checks. Reapplication failure contains the runtime instead of activating restored bytes.

Only receipts completed while live may reach the sender. Persisted ciphertext, hashes,
flags and authenticated snapshots authorize neither replay nor a fresh outer. Independent
caller-owned ports outside identity propagation remain trusted caller implementations;
the SDK cannot attest their hidden state. There is no rollback detection, secure erase,
clone fencing, backup-key revocation or whole-runtime/RNG rollback qualification.

The historical external scenario checker hardcodes the former positive cross-restart
claim and cannot validate this containment result without its own separately authorized
update. A checker failure is retained as a gate limitation; it is not converted to PASS.
The real G3 execution evidence is the exact candidate's Jest crash and archive suites.

**Clauses.** C-SDK §2, C-SDK §4.2, C-SDK §7.1, C-SDK §8.2, C-SDK §8.5, C-SDK §9, C-DLV §5.4, C-DLV §7.4.
