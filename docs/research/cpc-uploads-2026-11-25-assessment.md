# CPC uploads of 2026-11-25: assessment

Three PDFs were supplied. Following the `ingest-drop` procedure, each was isolated in the
scratchpad and read only by the `untrusted-reader` agent. Nothing was executed, and nothing
from them is copied into this repository.

| File | SHA-256 (first 16) | What it is |
|---|---|---|
| CPC_Consensus_Enhanced_Report_8.7.25.pdf (6 pp.) | `bb7d369f6017c44c` | "CPC-Consensus™ Integration Architecture: Medical Supply Chain Resilience Network Enhancement", a Markdown report printed to PDF |
| CPC_enhanced_Consensus_Supply_Chain_8.7.25.py.pdf (13 pp.) | `01df0202ec632855` | Its Python source printed to PDF, "MedicalChainCore v4.0, Contextual Proof-of-Condition" |
| Dark_flow_proofs_working_8.7.25.pdf (16 pp.) | `174ab4b66b52c9bf` | "Holographic Micro-Token Networks: Production-Grade Computational Methods", a migration-anomaly detector with notebook code |

None of the three files is a duplicate of an earlier upload. None contains a secret, personal
data or text addressed to an AI. The ledger rows are c057 to c061; the probe is
`probes/cpc-2026-11-25/darkflow_checks.py`.

## What they are, against what they claim

**CPC is not a consensus protocol in the BFT sense.**
- It has no fault model, no fixed validator set, no rounds and no agreement between nodes.
- A transaction passes when at least 4 of 5 local checks are true:
  - a 5 km geofence;
  - inventory: 3 of 4 factors;
  - biometric confidence ≥ 0.85;
  - cold chain 2–8 °C with 30–60 % humidity;
  - a "threshold" of at least 3 nearby nodes.
- The transaction is then appended to one node's local ledger.
- The "threshold signatures" are SHA-256 hashes of public strings, computed by the processing
  node itself; anyone can produce them.
- The "ZKP" and the "VDF" are SHA-256 constructions, labelled "Simulate" in the code.

**The headline numbers are not measurements (c057, c058).**
- 14.2 %, 48.1 % and 99.2 % are literals in the code. This one quote was verified against the
  rendered page (p12), as the `ingest-drop` procedure allows for a specific quote; the rest
  rests on the reader's extraction. The
  script prints "ALL TARGET METRICS EXCEEDED" unconditionally.
- 0.85 s, the per-layer success rates, the 99.3 % sync integrity figure and the 72 hours of
  offline operation appear nowhere in the code.
- The code's synthetic inputs pass three of the five checks by construction.
- The report's 0.6/0.4 Proof-of-Resilience weighting is not in the code.

**Dark flow is a monitoring method, not a consensus or a proof of one.**
- Of its mathematics, the standard parts are stated correctly: Hoeffding's inequality, the
  OLS variance formulas, and Grönwall for exponential decay.
- Two of its own statements are wrong as written. The probe recomputes both:
  - (c060) E‖D‖² = N·G, linear in N, not "O(N/S)". This holds in general, as
    (N/S)·Σ‖p_i − p̄‖² = N·G, with G the mean as the upload defines it (p3, quoted by the
    reader: `G ≡ (1/S) Σ ‖p_i − p̄‖²`). The probe checks it on unit rings. If G were the sum,
    O(N/S) would be right;
  - (c061) one migration moves D by up to 2·p_max, not p_max.
- Its "provable thresholds" also rest on further gaps:
  - it treats in-migration counts as if they were imbalances, ignoring out-migrations and the
    starting state;
  - its own simulator picks a source site and may then skip an empty one, so its migrations are
    not independent uniform pairs (corrected after the Revision 3 review: a destination drawn
    from the S − 1 other subnets of a uniform source is still uniform, 1/S, so that alone is not
    a defect);
  - the bound covers false alarms under a benign random null only, with no detection
    guarantee against an adversary.
- The Lyapunov section is a sketch, and the "full SDE derivation" it offers is not included.
- The printed code would not run: `FlowMetrics` is never defined, and the test file imports
  names it does not define.

## Is any of it applicable to Woven and not already in use?

| Idea | In Woven now? | Verdict |
|---|---|---|
| Real threshold signatures (per-axis BLS or FROST aggregate in place of 6+ Ed25519 signatures in a commit certificate) | No; certificates carry individual Ed25519 signatures | **Applicable and worth doing later.** It would shrink certificates and the per-message cost the A/B showed dominates. The upload only names it; its implementation is a hash. It needs a vetted library, so it does not fit the stdlib-only rule of the suites. |
| Merkle inclusion proofs for an audit trail | No; the testnet's values are opaque strings | Applicable at the application layer once there are blocks of transactions. It has no consensus effect. |
| Circuit breaker with hysteresis and recovery | Partly: Woven fails closed (quarantine, halt) but has no hysteresis on adaptive behaviour | Small, applicable idea. If adaptive timeouts are ever enabled, freeze the estimator (fall back to the fixed base) when its inputs swing beyond a threshold, and recover only after a quiet period. |
| Hoeffding false-alarm bound for health alarms (correlated failures per axis, witness lag) | No alarms exist; Woven uses Cantelli for timeouts | Applicable for operations monitoring, with the corrected increment (2·p_max) and its null-only scope stated. It is not a safety mechanism. |
| Context and physical predicates (geofence, cold chain, biometrics) as validity rules | No | Not a consensus feature. They could be application validity predicates, but only with attested sensors; otherwise any validator can lie about them. Out of scope. |
| Offline queue and mesh sync | No | Not applicable to safety. A BFT chain cannot commit while partitioned from a quorum; an offline queue is a client concern. |
| ZKP and VDF | No | Not needed by the current protocol. A VDF matters only for unpredictable leader election, which Woven does not use (round-robin proposers). |

**Summary.** Nothing in the uploads changes Woven's safety or liveness argument. One idea is
worth a later work item: real per-axis threshold signatures for certificate size and message
cost. Two are minor operational ideas: hysteresis for adaptive behaviour, and corrected
Hoeffding alarms.
