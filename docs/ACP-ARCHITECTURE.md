# ACP Architecture

**Project:** ADUBA Chain  
**Document:** `ACP-ARCHITECTURE.md`  
**Version:** v0.1  
**Status:** Architecture proposal — for review  
**Repository:** `ADUBA-NODE/docs/`

---

## 1. Purpose

This document describes the proposed architecture of **ACP (ADUBA Consensus Protocol)** and the responsibilities it is expected to fulfill within ADUBA-NODE.

ACP is intended to be ADUBA's native consensus design, based on a Tendermint-style Byzantine Fault Tolerant (BFT) model. It is not described as a simple rename of CometBFT. Its protocol rules, messages, validation, safety conditions, and implementation must be independently specified and tested.

ACP remains under development. This document does not claim that ACP is production-ready, audited, or suitable for mainnet deployment.

## 2. Goals and non-goals

### 2.1 Goals

- Define a round-based BFT consensus architecture.
- Specify proposal, prevote, precommit, locking, valid-round, timeout, and round-change behavior.
- Define quorum and commit-certificate verification.
- Make block commitment and finality rules explicit.
- Define validator identity, voting power, and equivocation handling.
- Provide a clear interface between consensus and deterministic state transition.
- Support reproducible tests and future security review.

### 2.2 Non-goals

ACP does not define:

- Smart-contract instruction semantics or AVM runtime behavior.
- ADF asset-standard behavior.
- Wallet user interfaces.
- A token price or investment promise.
- Cross-chain interoperability guarantees.
- Production performance or security claims without evidence.

## 3. Architecture overview

```text
                  ADUBA-NODE
                      |
          +-----------+-----------+
          |                       |
          v                       v
   TRANSACTION / BLOCK       VALIDATOR SET
      CANDIDATES             - identity
          |                  - public key
          v                  - voting power
     PROPOSAL BUILDER              |
          |                       |
          +-----------+-----------+
                      |
                      v
                 ACP ENGINE
          +-----------+-----------+
          |           |           |
          v           v           v
       PROPOSE      PREVOTE    PRECOMMIT
          |           |           |
          +-----------+-----------+
                      |
                      v
            LOCK / VALID-ROUND LOGIC
                      |
                      v
             QUORUM CERTIFICATE
                      |
                      v
             COMMIT VERIFICATION
                      |
                      v
             COMMITTED BLOCK
                      |
                      v
          DETERMINISTIC STATE TRANSITION
                      |
                      v
                STATE STORE
```

The diagram is conceptual. Exact module boundaries and data structures must be reconciled with the current ADUBA-NODE source before implementation changes.

## 4. Validator set and voting power

ACP operates with a validator set for each consensus height.

Each validator should have a protocol-recognized identity and signing key. The validator-set definition must specify:

- Validator identifier and public-key format.
- Voting-power assignment.
- Validator-set activation height and update rules.
- Signature verification rules.
- Duplicate identity/key rejection.
- Validator removal, suspension, or jail rules where supported.
- Persistence and recovery requirements.

### 4.1 Initial voting-power policy

The current design direction is equal voting power for the initial test configuration. A four-validator configuration may be used temporarily for controlled tests; it is not a permanent validator-count limit.

Stake-weighted voting power may be considered later, but it requires a separate, explicit specification covering stake snapshots, updates, rounding, validator-set transitions, and attack resistance.

### 4.2 Quorum

The current design decision is a quorum of **strictly more than two-thirds of total voting power**.

Let `V` be total voting power and `Q` be voting power represented by valid votes for the same proposal/block identifier.

A quorum is reached when:

```text
3 * Q > 2 * V
```

Implementations should use integer-safe arithmetic and avoid floating-point quorum calculations.

A quorum is not merely a count of signatures. The implementation must verify signer membership, voting power, signature validity, height, round, step, and the exact block or value being certified.

## 5. Round-based consensus lifecycle

ACP is designed around heights and rounds. A height identifies the block position being decided; a round is an attempt to decide the value at that height.

The detailed transition rules must be specified normatively in the ACP protocol specification. The following is the high-level lifecycle.

### 5.1 Propose

A designated proposer for the current height and round proposes a candidate block/value.

Nodes must validate the proposal envelope and candidate according to protocol rules. Proposer selection, proposal validity, and invalid-proposal handling must be deterministic and testable.

### 5.2 Prevote

Validators broadcast a signed prevote for the proposed block identifier, or a nil value, according to the protocol rules.

A node must reject malformed votes, invalid signatures, unknown validator identities, and votes that do not match the expected height/round/step context.

### 5.3 Precommit

After observing the required prevote conditions, validators may broadcast a signed precommit for a block identifier or nil, as defined by ACP's locking and valid-round rules.

A node must not infer a commit from a raw vote count without validating the complete voting context and quorum.

### 5.4 Locking and valid-round

ACP must define when a validator locks on a value and the exact conditions under which it may change or release that lock.

The protocol must also define how a valid-round proof is represented and verified when a proposal relies on a value from an earlier round.

Locking and valid-round rules are safety-critical. They must not be simplified or altered in implementation without corresponding protocol analysis and tests.

### 5.5 Timeout and round change

Timeouts allow progress to resume when a round does not complete.

ACP must specify:

- Timeout behavior for each consensus step.
- Timeout progression/backoff policy.
- Round-change message format and signature checks.
- Evidence required to enter a later round.
- How locks and valid-round information are preserved across rounds.
- Handling of delayed, duplicated, and out-of-order messages.

Timeouts support liveness; they do not weaken quorum or safety requirements.

## 6. Quorum Certificate (QC) and commit verification

A **Quorum Certificate (QC)** is a verifiable collection or aggregate representation of votes meeting the required quorum for a specific consensus context.

At minimum, QC verification must bind together:

- Chain identifier.
- Height.
- Round.
- Consensus step or certificate type.
- Block/value identifier.
- Validator-set context.
- Signer identities and voting power.
- Valid signatures.

The exact wire format, aggregation method, and canonical encoding must be specified separately.

### 6.1 Required verification sequence

Before a candidate is accepted as committed, the node must verify the required commit evidence and QC according to the protocol rules.

The current ADUBA design direction requires QC/commit verification before candidate execution/application and final chain inclusion. This ordering must be consistently implemented and tested; it must not be silently changed by the execution layer.

A QC must not be accepted if it is replayed across chains, heights, rounds, validator sets, or block identifiers.

## 7. Finality

A block is considered committed only when the ACP-defined commit conditions have been satisfied and verified.

The implementation must distinguish:

- A proposed block.
- A block that has received partial votes.
- A block with a valid prevote quorum.
- A block with a valid precommit/commit certificate.
- A committed block.
- A block whose state transition has been successfully applied.

The exact relation between consensus commitment and state-application failure must be defined. A node must not silently reinterpret a committed block as uncommitted because local execution failed. Deterministic execution validity and protocol-level invalid-block handling must be specified before production use.

## 8. Byzantine fault assumptions and safety

The design uses a greater-than-two-thirds voting-power quorum. Its safety assumptions depend on the validator set and voting-power model.

The protocol specification must define the tolerated Byzantine voting-power bound and explain the assumptions under which conflicting commits are prevented.

For an equal-weight validator set, tests must cover the relationship between validator count, quorum rounding, and Byzantine participation. For a weighted set, the analysis must use voting power rather than validator count.

The following must be addressed:

- Conflicting votes and equivocation.
- Duplicate or replayed messages.
- Invalid or stale validator-set data.
- Conflicting certificates.
- Malformed proposal and vote payloads.
- Network partitions and delayed messages.
- Validator restart and persisted lock recovery.
- Key compromise and validator removal procedures.

Do not claim Byzantine safety solely because a test network reaches quorum in normal conditions.

## 9. Message validation and persistence

Every consensus message should be validated against the active chain and consensus context before it changes protocol state.

The implementation should define canonical serialization and signature domains to prevent ambiguous encoding and cross-context replay.

Safety-critical state that may need durable persistence includes:

- Current height, round, and step.
- Locked value/block identifier and lock round.
- Valid-round information.
- Votes already signed or observed, as required by the anti-equivocation design.
- Validator-set context.
- Commit certificates and block identifiers.

Persistence semantics, crash recovery, and atomicity must be tested. A restart must not cause a validator to sign conflicting votes for the same consensus context.

## 10. Interface with execution and state transition

ACP and execution have separate responsibilities:

- **ACP:** validator agreement, quorum, commitment, and finality.
- **Execution/state transition:** deterministic validation and application of committed transactions under the protocol rules.

The node should expose a narrow, explicit interface between the ACP engine and the state-transition subsystem. The interface must identify the candidate/block, verified commit evidence, protocol version, and execution/application result.

The ordering in this design is:

```text
Candidate block
      |
      v
ACP proposal and voting
      |
      v
Required quorum / commit evidence
      |
      v
QC and commit verification
      |
      v
Committed candidate
      |
      v
Deterministic execution / state application
      |
      v
Persisted state and block metadata
```

This reflects the current ADUBA design direction. It is not a generic rule for all BFT systems. The failure semantics between commitment and state application must be formally specified so that all honest nodes recover and behave consistently.

AVM and AFE are documented separately in `ADUBA-CHAIN/AVM-AFE-ARCHITECTURE.md`. ACP must not implement smart-contract semantics or depend on AVM internals.

## 11. Observability and operational controls

The implementation should expose structured, non-sensitive diagnostics for:

- Current height, round, and step.
- Proposal acceptance/rejection reasons.
- Vote counts by voting power.
- QC verification outcomes.
- Timeout and round-change events.
- Equivocation evidence.
- Commit and state-application status.
- Validator-set changes.

Metrics and logs must not expose private keys or secret signing material. Operational controls such as rate limits, message-size limits, and peer controls should be documented and tested separately.

## 12. Testing and validation requirements

ACP requires layered testing before any production claim.

| Test area | Required examples |
|---|---|
| Unit tests | Vote validation, quorum arithmetic, proposer selection, lock transitions |
| State-machine tests | Proposal → prevote → precommit → commit |
| Safety tests | Conflicting proposals, equivocation, conflicting certificates |
| Liveness tests | Missing proposer, delayed messages, timeout and round change |
| Network tests | Partition, reordering, duplication, message loss, reconnect |
| Persistence tests | Restart during each consensus step; lock and anti-equivocation recovery |
| Fuzz tests | Malformed proposals, votes, certificates, and encodings |
| Integration tests | ACP with block storage and deterministic state transition |
| Multi-node tests | Honest and Byzantine fault simulations across validator configurations |

Tests should include the temporary four-validator equal-weight configuration and additional configurations that exercise quorum boundaries. Passing tests do not replace formal review or independent security assessment.

## 13. Implementation status and repository alignment

This document is an architecture baseline, not proof that every described feature exists in the current ADUBA-NODE code.

Before changing implementation, perform a source audit and map each requirement to:

- Existing code.
- Existing tests.
- Missing behavior.
- Inconsistent or unsafe behavior.
- Required remediation.
- Evidence of validation.

Do not modify node code merely to make it appear consistent with this document. Where code and specification differ, record the discrepancy and resolve it through an explicit design decision and tests.

## 14. Proposed implementation milestones

| Milestone | Deliverable | Exit criteria |
|---|---|---|
| M1 | Protocol state-machine specification | All transitions and safety invariants defined |
| M2 | Message and certificate specification | Canonical schemas, signing domains, and validation rules defined |
| M3 | Source-to-spec audit | Current code mapped to requirements; gaps documented |
| M4 | Remediation plan | Changes prioritized by safety and correctness |
| M5 | Adversarial validation | Safety, liveness, persistence, and network tests pass |
| M6 | Independent review | Protocol and implementation reviewed before production consideration |

No completion date or mainnet readiness is implied.

## 15. Open decisions

The following require explicit specification or approval:

1. Exact proposer-selection algorithm.
2. Normative transition rules for every height/round/step.
3. Exact locking and valid-round conditions.
4. Timeout values and progression policy.
5. QC encoding, aggregation, and canonical verification format.
6. Validator-set update and activation rules.
7. Formal Byzantine voting-power bound and proof assumptions.
8. Commit-versus-execution failure and recovery semantics.
9. Crash-safe anti-equivocation persistence.
10. Protocol upgrade and version negotiation rules.

## 16. Status and disclaimer

**Status:** v0.1 architecture proposal for review.

ACP is under development and is not represented here as audited, production-ready, or mainnet-ready. This document must be reconciled with the current ADUBA-NODE implementation, the ACP milestone specification, the security threat model, and the testing and validation plan before implementation decisions are finalized.
