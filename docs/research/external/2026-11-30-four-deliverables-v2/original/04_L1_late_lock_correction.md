# L1 — Late-lock dissemination and synchronized proposal barrier

**Status:** candidate research correction, not runtime authorization or a completed liveness theorem. This is an independently developed proposal; the actual post-merge candidate and TLC trace were not accessible. Baseline: `docs/research/rule-of-five-and-unasking.md` §5.1, `woven-maths-current.md` §§3 and 10 (O2/O10), archived Python `choose_proposal`, `learn_lock_cert`, `verify_lock_cert`, `sign_precommit_and_lock`.

## 1. Diagnosis

Change 11 relays the PV QC behind a lock with the precommit and proposes the highest known prior-round QC. A proposer may nevertheless send a proposal before a late lock QC arrives. The lock holder is correctly unable to vote for an incompatible proposal without a sufficiently recent proof. At exactly q honest validators on its axis, one refusal prevents a product PV QC unless the Byzantine participant cooperates. A timely network alone does not imply the proposer knew the highest lock at the instant of proposal. A one-time relay can be lost. A fixed delay or a report quorum alone does not prove this knowledge condition.

The original runtime has a second-stage rule: for a different locked value a value precommit requires a persisted same-value prevote with a suitable prior-round unlock proof. No new liveness patch may remove this guard, rewrite an already signed slot, lower a quorum, treat a timeout as an unlock proof or authorize Mu without the accepted failed-round rule.

## 2. Proposed correction (L1-C1)

Preserve the signer transition rules. Modify only evidence dissemination and the round synchronization/proposal scheduler:

1. On round entry, atomically close all lower-round signing slots for that height in the durable signer (including delayed old-round precommits), and record an authenticated round-entry status with the highest verified prior-round PV QC known, or explicit absence. Include the QC behind the latest durable lock, even after restart. A status is not a vote or unlock proof. This closure is a new signer scheduling guard and requires M4 refinement; it does not erase an earlier lock.
2. Retain and periodically re-gossip verified lock QCs and highest prior-round QCs while the height is open; retry on reconnect and at round entry. Persist or reconstruct the highest *lock* QC. If a higher known QC was not persisted, reconstruct through gossip; do not discard a durable lock QC. Bound bandwidth through deduplication and bounded retransmission cadence. A stale or invalid status never affects a lock or advances a round on its own.
3. Establish a round synchronizer whose post-GST good rounds have bounded honest-entry skew S, a common round, sufficient overlap, and a correct designated proposer. Authenticate round-advance evidence; no unbounded wait for all peers. Use an established pacemaker design or verify the project's extension; a mere maximum round seen is not a synchronizer. Do not change `skip_target_round` without a separate proof of its synchronization effect.
4. Honest proposer waits a collection interval G from its entry into round r, while continuing to collect/verify QCs. Propose the value of the highest valid QC with round k<r, including proof, or a valid fresh value if no QC exists. A newly received higher prior QC before the proposal replaces the candidate. Once a proposal is signed for the round, do not equivocate or amend it; relay the new QC and defer to the next round if the attempt cannot succeed.
5. Give honest voters a proposal and prevote window long enough to cover entry skew, collection interval, delivery, validation and witness-backed signing. Continue existing timeout and Nil rules after the valid windows. A late QC never authorizes a previously closed old-round slot.

A status message should be bound to protocol version, domain, epoch, height, target round, sender, and QC hash (or absence); verify its attached QC fully using M3. One status per round per identity is useful as an audit convention, but QC gossip may update independently. Do not use reported lock state alone as authority. The correction is not a new threshold certificate and does not require a Byzantine response to release a lock.

## 3. Conditional good-round theorem

Fix a height and roster with ≤f Byzantine validators per axis and all honest validators responsive. After GST suppose a correct-proposer round r has all honest entry times t_i in [a,a+S]. Each honest entry closes all lower-round slots, announces its durable lock QC, and all such messages/validation complete at each honest receiver within D (including retries, processing and relevant bounded witness service). No honest node signs in a lower round after its entry. Honest nodes cannot cast non-Nil round-r prevotes before the authenticated scheduled proposer sends its valid proposal. Assume no round skip or timeout aborts the good round before its required progress budget; this is a synchronizer proof obligation, not an automatic property of existing weak skips. All honest validators accept the selected value, have its data, remain active, and can obtain required witness authorization within a bound. Every authenticated valid QC received has the exact current height/epoch context.

Let the proposer enter at t_p≥a and wait at least G_real>S+D. All honest nodes have entered and closed lower-round slots by a+S; the latest lock QC at each entry reaches the proposer by a+S+D. Consequently, when it proposes, no further honest lower-round lock can be created, and its chosen QC round k is at least every honest lock round. If no lock exists, no proof is required. If a lock has round exactly k, same-round PV uniqueness (S1) ensures its value is the proposed value. If an honest lock has a different value and a lower round ℓ, then ℓ≤k<r and the carried QC satisfies the existing unlock guard. Every honest node may therefore prevote the proposed value. With q_A=n_A−f_A honest responsive voters per axis, a current-round product PV QC forms. Dissemination allows every honest node to see that QC after its own prevote, and the existing precommit guard is satisfied even for a different earlier lock because the local prevote contains the unlock proof. Honest precommits form a product PC QC; every honest node that receives and verifies it may decide. No Byzantine vote is required. This proves a conditional commit in a good round, not existence of good rounds.

For the proposed discipline, the closure step eliminates the possibility that a participant changes its prior-round lock after its status was sent. Without that step, the collection theorem is unsound. A quorum of entry reports alone does not imply every honest lock is represented: an honest lock holder can be outside the report quorum.

## 4. Timing budget and eventuality obligation

If the collection timer is local and its clock-rate error is bounded by ρ, use G_local/(1+ρ)>S+D. Let D_p bound proposal delivery/validation, B_pv bound authorized prevote execution, D_v bound dissemination/validation/assembly of the PV QC, B_pc bound authorized precommit execution, and D_c bound PC certificate dissemination. A conservative earliest-entry-to-commit bound is

    T_good = S + G_local/(1−ρ) + D_p + B_pv + D_v + B_pc + D_c.

Provision phase-specific deadlines (not merely a total deadline) so no honest node times out or skips before the relevant phase bound. With a common local total timeout T, require T/(1+ρ)>T_good; use strict margin. All quantities must be defined and measured or bounded; existing timeout backoff and optional cap may not satisfy the bound. Unknown or arbitrarily long witness wait means no finite bound is justified. Power loss, repeated quarantine or one exact-target startup wait can prevent progress and must be excluded by explicit liveness assumptions, not hidden by the proof.

To derive eventual liveness, prove a synchronizer theorem: after GST and stable service, if no commit occurs, eventually a correct proposer has such a good round with the stated entry skew, phase overlap and adequate timers. Then the good-round theorem contradicts no commit. Fairness of aggregate Next is insufficient; require honest send/delivery, verification, signing, timers and proposer scheduling progress, and enough round overlap. Proposer rotation alone does not prove overlapping rounds. With bounded finite rounds the checker cannot establish unbounded progress by forcing a commit or removing timeouts at the final round.

## 5. Safety argument and boundaries

The added gossip and status steps append or cache authenticated evidence; they do not sign consensus slots or unlock anyone. Closing earlier signing slots removes possible honest actions. Delaying proposals restricts action scheduling. In the fixed-roster core, map these steps to stuttering or existing honest round-advance actions; every newly issued vote still satisfies the existing guards. If that simulation is established, S1 safety transfers to the candidate. The mapping must account for crash recovery, durable lower-round closure and any changes to the pacemaker. It is not already machine-checked. Future-round QCs may be cached but cannot serve as an earlier-round unlock proof; select k<r. Do not use Mu as an automatic liveness escape: the all-round certified-failure rule may itself be blocked by a noncooperative Byzantine validator and a planted lock. The primary theorem assumes a valid ordinary proposal.

## 6. Failing-first model and test plan

Create a separate research model of network delivery, local clocks/abstract bounded delays, one proposal per round, durable closed-round floor, local QC knowledge, lock actions, witnesses abstracted as bounded service, and partial synchrony. Preserve the archived core unchanged. Reproduce the actual reported TLC trace when available; until then model the documented late-lock gap explicitly. Check agreement and liveness separately. Liveness experiments need meaningful cycles or a sound finite abstraction of unbounded rounds; finite prefix reachability alone is insufficient.

| Campaign | Required evidence |
|---|---|
| Original late-lock schedule | Known failure reproduced, with precise proposer knowledge and late PC/QC timing |
| Candidate with bounded synchrony | Good-round conditions imply commit; test both axes at bound and asymmetric placement |
| Hidden lock outside report quorum | Demonstrate why report count alone fails; candidate uses timed entry/relay condition |
| Remove lower-round closure | Reproduce lock-after-status race |
| Remove collection wait | Reproduce early-proposal race |
| Drop QC relay once | Retry eventually supplies QC within assumed post-GST bound |
| Re-lock at higher round and future-QC injection | No invalid proof or signing below floor |
| Two conflicting claimed same-round QCs | Invalid certificate or out-of-bound fault; no unsafe acceptance |
| Crash after durable lock, before gossip; resume | Recover lock proof or quarantine; no stale proposal authority |
| Witness delay/quarantine, clock skew, skip scheduling | No unsupported liveness claim; no safety violation |
| Unsafe control: unlock on timeout or relax stage 2 | Negative control sought; preserve known unsafe histories |

Execute small TLC configurations (4+4 one fault per axis where feasible, smaller mirrored axes for debugging); record completed states separately from timeouts. Then prove synchronizer and safety refinement independently and test real multi-host schedules. No TLC or executable campaign for this new candidate has been run here.

**Decision proposed:** authorize L1-C1 research and failing-first formal model only. Do not merge a runtime change until the original counterexample is reproduced, safety correspondence is verified and a meaningful conditional progress argument survives independent review. O5.1 remains HOLD.
