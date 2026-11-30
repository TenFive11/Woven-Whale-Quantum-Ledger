# S1 — Unbounded-round agreement for the fixed-height Woven core

**Status:** complete written mathematical argument for the archived abstract transition rules, proposed for independent review; not mechanically checked. No production or implementation safety claim. 2026-11-30.

## 1. Source and scope

Archive a616149786acd5688d49fa24b1a2dd75c2f7b79b: `formal/formal_p2_corrected/WovenP2_Core.tla` (SHA-256 59b47c27ffb1040596470b295125581843e6aa8b19f11092a643c45dd10a4f35), `WovenP2_Unask.tla` (dc4c2003479f9cb4f0d0651c3272f6aa214548dceba590fe766abad639a58b5a), `WovenP2_UnaskCrash.tla` (0dd4d03b7393406ab14c4a684d2caf74d3ae47d609e33db9bc250a26f628a9e5), and `docs/research/woven-maths-current.md`, §§1–4. This is a new proof, not the later S1 artifact reported on main.

Fix one domain, epoch, height and roster. Warp W and Weft E are disjoint finite nonempty sets. Rounds are nonnegative integers; every finite execution prefix has finitely many recorded votes. For the finite TLA+ instances take Rounds={0,...,R} for arbitrary R, then use the same proof on finite prefixes with no predetermined R. UNSAFE_UNLOCK=FALSE. UNLOCK_ENABLED may be false or true. Byzantine identities are fixed during the height; arbitrary equivocation, abstention and out-of-order messages are permitted. Authentication binds the complete vote to one enrolled identity and slot. Honest histories are append-only; crashes may quarantine but never erase durable history. No dynamic roster, rollback, key compromise of additional identities, or unverified certificate acceptance. Nil is not a decidable value.

Let q_A=n_A-f_A, f_A=floor((n_A-1)/3), for A in {W,E}. Assume there exists one safe axis A* with |B∩A*|≤f_A*. No restriction on the other axis is needed for safety. Define PV(r,x), PC(r,x) to mean product prevote and precommit certificates, respectively. Certificates count distinct enrolled identities and match domain, epoch, height, round, phase and value. All predicates refer to authenticated historical votes, not receipt order.

## 2. Local historical invariants (core)

I1. Each honest identity casts at most one vote of each kind at each round. All newly cast votes have nondecreasing round numbers; a new prevote in a round follows any previously cast vote in a strictly earlier round. An honest precommit is preceded by its own prevote in that round.

I2. Each honest non-Nil precommit at r has a PV(r,x) certificate. The active lock is exactly the value and round of the highest historical non-Nil precommit; absent one, it is Nil,-1. Quarantined validators have no usable lock and cast no votes.

I3. Any honest prevote for w at r, following its own non-Nil precommit for v≠w at r0<r, has a historical PV(k,w) for some r0≤k<r. This is the historical form of `Inv_PrevoteRespectsPriorPrecommit`. Nil prevotes are excluded from I3 and cannot remove the lock.

I4. Any honest decision has a historical PC(r,x) for its decided value. Votes, certificates and decisions used as evidence do not disappear from the abstract history.

### Base case

Init sets all honest rounds to 0, phase PROPOSE, locks Nil,-1, rMaxSigned=-1 and histories empty; decided=Nil. I1–I4 hold vacuously or directly. In the Unask initialization only Byzantine histories are prepopulated; honest invariants still start empty.

### Preservation by every action of WovenP2_Core.Next

- HonestPrevoteValue: PROPOSE and OwnPrevote=ABSENT, together with the round discipline, prevent duplicate/lower-round voting. Let r0 be any earlier non-Nil precommit for v different from the new w. The latest historical lock ℓ has ℓ.round≥r0 (by I2); an absent lock is impossible. If ℓ.value=w, ℓ.round>r0 (I1) and PV(ℓ.round,w) exists by I2, with ℓ.round<r. If ℓ.value≠w, PriorRoundUnlockProofValid requires PV(k,w) and ℓ.round≤k<r, so r0≤k<r. UNSAFE_UNLOCK is disabled. Thus I3 holds for every earlier precommit, not only the latest. Other histories/locks unchanged.
- HonestPrevoteNil: same slot/round guards; no non-Nil prevote obligation; no lock change.
- HonestPrecommitAndLock: PREVOTE phase, own precommit absent, HasPrevoteQC and strictly higher lock round. The action appends one PC and sets lock to that exact highest PC. No earlier higher-round prevote exists. Therefore a newly added PC cannot invalidate I3 for an already recorded later prevote. The prior unlock proof guard for different lock value is retained; no safety reliance on a Nil-prevote bypass.
- HonestPrecommitNil: PREVOTE phase and own slot absent; preserves lock and I3; no higher-round recorded vote. Nil is never a value certificate.
- HonestAdvanceRound: strictly increases current round, returns to PROPOSE and changes no histories or locks.
- HonestDecide: HasPrecommitQC is required and decided is initially Nil; only the decision changes, preserving I4.
- CrashToQuarantine: lock becomes LockedUnknown; no signing while quarantined; histories, maximum signed round and decisions retained.
- ResumeIncompleteHeight: reconstructs exact latest non-Nil precommit from immutable history, or Nil,-1 if none; rResume>rMaxSigned ensures future signing cannot precede history even if current round had advanced further before crash. I1–I4 preserved.
- ByzantinePrevote/ByzantinePrecommit/ByzantineDump: add only Byzantine records. Honest histories unchanged; existing QC evidence remains valid because signer sets only grow. Dump is not needed as a reduction for this proof; arbitrary partial ballots are allowed.
- Stuttering: unchanged state.

Round discipline justification: rMaxSigned tracks the maximum of honest signed rounds. PROPOSE contains no signed current-round slot in an active node (Init, strict AdvanceRound, Resume above max). PREVOTE is reached only after an own prevote; PRECOMMIT only after an own precommit. Crashes preserve phase/history, resumption restores PROPOSE above all signed rounds. This establishes the ordering used in I1; no assumption of synchronized honest rounds is made. I2's exact latest-lock statement is stronger than the one-sided maximum condition and follows directly from the assignments in Init, precommit, crash and resume. All finite-history witnesses remain valid under later additions.

## 3. Global lemmas

**L1 (honest intersection).** For any two product signer sets U,V, their intersections with A* each have size ≥q. Thus |U∩V∩A*|≥2q−n=n−2f≥f+1. Since ≤f members of A* are Byzantine, at least one common member is honest. In fact the exact sufficient bound is |B∩A*|<2q−n; the source uses the standard f-bound.

**L2 (same-round uniqueness).** PV(r,x) and PV(r,y) with x≠y would share an honest signer by L1, contradicting I1. The same argument holds for two precommit certificates of one round. Additionally any PC(r,x) implies PV(r,x), because its safe-axis quorum includes at least one honest non-Nil precommitter, which by I2 had that prevote certificate. This works even if an honest precommitter's own prevote was Nil where the source permits it.

**L3 (first conflicting prevote QC barrier).** Fix a historical PC(r0,x). Suppose some PV(r,y) with r≥r0 and y≠x exists in a finite trace prefix. Pick the least such r among ALL conflicting values. r=r0 contradicts L2 because PC(r0,x) implies PV(r0,x). Otherwise choose honest h in the intersection of PC(r0,x) and PV(r,y), by L1. By I1, h's round-r prevote was cast after its round-r0 precommit (later delivery of the PC certificate is irrelevant). I3 gives PV(k,y) with r0≤k<r. That contradicts minimality of r. Hence no conflicting PV exists at r≥r0. If a conflicting PC existed there, L2 would imply such a PV. QED.

The argument uses the least round in the *historical certificate set*, not the first certificate observed in wall-clock time. It is therefore unaffected by asynchronous assembly or delayed delivery of earlier-round messages.

## 4. Main theorem

For any two PC(r,x), PC(s,y), order their round indices r≤s. L3 forbids y≠x. Every honest decision has such a PC by I4; consequently all honest non-Nil decisions agree. This proves the archived `Inv_QuorumBarrier` and `Inv_Agreement` for the safe core in every finite prefix, with no round cutoff. An infinite behavior violating agreement would have a finite witness prefix, already excluded. No fairness or timing assumption is needed for safety. This proves neither validity of application values nor eventual progress.

## 5. Withdrawal extension (Mu)

Use `WovenP2_Unask` or `WovenP2_UnaskCrash` with CERT_MODE="both", or CERT_MODE="either" only when BOTH axes meet their Byzantine bounds. Every round below a Mu vote must be certified failed by Nil precommits. The source counts Byzantine identities as available Nil signers in the abstraction; the following intersection reasoning applies even with that adversarial maximum. For actual certificates require authenticated Nil votes.

F1. A certified-failed round cannot have a non-Nil PC: in the "both" case take the safe axis; in the "either" case with both axes safe take the certified axis. The Nil quorum and any value PC quorum intersect honestly, contradicting single-slot precommit uniqueness. This remains true if evidence is assembled later.

I1,I2,I4 survive the two added Mu actions: the same phase/slot guards apply, Mu precommit requires a current PV for Mu and updates the highest lock. Crash recovery treats Mu like any other non-Nil value. I3 as stated is not invariant for Mu prevotes; replace it with I3Q: I3 only for a later ordinary (non-Mu) value w. Its preservation is the same as in the core, since prior locks may include Mu and the ordinary prevote guard is unchanged. For a later Mu prevote, require `MuVotable(r)` instead, including failure evidence for every earlier round.

Redo L3: if the least conflicting PV at r>r0 is ordinary, use I3Q. If it is Mu, an honest prevoter exists on the safe axis; its Mu guard implies r0 certified failed, contradicting the existing PC(r0,x) by F1. Same-round conflict remains impossible by L2. Thus the same agreement theorem holds in the stated withdrawal regimes. Mu may be precommitted and later replaced by an ordinary value before any decision; this is not itself a fork.

**Not covered:** CERT_MODE="either" with only one safe axis; CERT_MODE="none"; weakened failure certification starting only at local lock round; unsafe unlock; local-cap/ROF alternative transition systems. The archive contains counterexamples for several excluded variants. Do not generalize the theorem to them.

## 6. Machine-checking work order

1. Encode the stronger history/phase/lock invariants in a sibling proof module against the hashed source. Prove Init and each Next disjunct preserves them (TLAPS or equivalent). Treat immutable histories and finite quorum sets explicitly; avoid treating the conclusion as an assumption.
2. Prove quorum intersection, certificate provenance, and least-conflicting-round argument using well-ordering of natural numbers. For Unask prove I3Q and failed-round exclusion separately. Do not use a bounded checker as the induction proof.
3. Run negative controls: unsafe unlock, removal of durable history, unsafe withdrawal mode, both axes over bound. Keep bounded checker results as corroboration only; some controls require carefully chosen configurations and are not claimed executed here.
4. Verify exact correspondence to the latest main TLA+ sources; then undertake implementation refinement, authenticated evidence and fixed-height-to-epoch composition. Do not infer these from S1.

**Proposed claim:** Written proof for the fixed-height, fixed-roster abstract Woven core, and specified Mu variants, for arbitrary rounds under a fixed disjunctive fault bound and intact honest histories. Classification: proposed Proved (written argument) after independent review; not mechanically proved now. O3 and P2/P3/P4/P5 are not automatically closed.
