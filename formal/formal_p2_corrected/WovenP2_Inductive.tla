------------------------- MODULE WovenP2_Inductive -------------------------
(*
 * Research S1 / open item O3: an inductive lock-evidence invariant for the
 * canonical spec WovenP2_Core (which this module extends and does not change).
 *
 * The three obligations, for a candidate J:
 *   (1) Init => J
 *   (2) J /\ [Next]_vars => J'                       (inductiveness)
 *   (3) J => NoConflict  (under DisjunctiveFaultBound)
 *
 * The candidate is in the Tendermint family "a lock, and every vote that departs
 * from an earlier precommit, is justified by a prevote certificate (a polka)":
 *   - Inv_PrecommitJustified: every honest value precommit has a prevote QC in
 *     its round;
 *   - Inv_LockProvenance: an honest lock (v, rl) is the validator's own precommit
 *     for v in rl, with a prevote QC;
 *   - Inv_LockMaxPrecommit: the lock round is the validator's highest value
 *     precommit;
 *   - Inv_PrevoteRespectsPriorPrecommit: an honest validator that precommitted v
 *     in r0 and prevotes w # v in r > r0 holds a prevote QC for w in a round in
 *     [r0, r);
 *   - Inv_RoundDiscipline, Inv_SingleSlotUniqueness, Inv_DecideProvenance;
 *   - Inv_ProofHist (new): the recorded unlock proof is a real one.
 * The iterations J0 .. J3 below are recorded with their TLC results in
 * docs/research/probes/s1-induction/README.md.
 *
 * Checking inductiveness with TLC: an initial predicate IndInit_Jk ==
 * (generator) /\ TypeOK /\ Jk, with INVARIANT Jk. The generator is a superset of
 * the states satisfying TypeOK /\ Jk (argued at each conjunct below), so
 * IndInit_Jk is exactly TypeOK /\ Jk over the constants' type domain. TLC then
 * checks Jk on every successor: a violation is a counterexample to induction
 * (CTI), a two-state trace. The check is bounded by the constants' type domain,
 * not by reachable depth.
 *
 * Byzantine messages: IndInitAnyByz_* lets them range over every subset; it is
 * the one to use for obligation (2). IndInit_* fixes them to every (b, r, v)
 * (max adversary). That is sound for obligation (3) only (README, section 4):
 * J reads certificates positively, so a CTI whose successor lacks a
 * certificate a Byzantine vote could supply is invisible from the full sets.
 * MutPrecommitAndLock is a planted bug for the control that shows this.
 *)
EXTENDS WovenP2_Core, TLC

----------------------------------------------------------------------------
(* Additional conjuncts *)

\* LockProvenance, second conjunct, on its own (used by the message-level J0).
Inv_PrecommitJustified ==
    \A m \in precommits : (m.v \in Values) => HasPrevoteQC(m.r, m.v)

\* The unlock proof recorded at prevote time. TypeOK of the core does not type
\* pvProofHist; this conjunct types it and says that a recorded proof round is
\* earlier than the round and carries a prevote QC for the value prevoted.
Inv_ProofHist ==
    /\ pvProofHist \in [Honest -> [Rounds -> {-1} \cup Rounds]]
    /\ \A n \in Honest, r \in Rounds :
         pvProofHist[n][r] # -1 =>
           /\ OwnPrevote(n, r) \in Values
           /\ pvProofHist[n][r] < r
           /\ HasPrevoteQC(pvProofHist[n][r], OwnPrevote(n, r))

----------------------------------------------------------------------------
(* Candidate invariants, in the order they were tried *)

\* J0: only what the proof of J => NoConflict uses (message-level).
J0 ==
    /\ TypeOK
    /\ Inv_ProofHist
    /\ Inv_SingleSlotUniqueness
    /\ Inv_PrecommitJustified
    /\ Inv_PrevoteRespectsPriorPrecommit

\* J1: J0 plus the lock rules' evidence.
J1 ==
    /\ J0
    /\ Inv_LockProvenance
    /\ Inv_LockMaxPrecommit

\* J2: J1 plus the signing discipline.
J2 ==
    /\ J1
    /\ Inv_RoundDiscipline

\* J3: J2 plus decision provenance (for Agreement). J3 = CoreInductiveInv /\ Inv_ProofHist.
J3 ==
    /\ J2
    /\ Inv_DecideProvenance

J == J3

----------------------------------------------------------------------------
(* Safety properties *)

NoConflict ==
    \A r1, r2 \in Rounds, v, w \in Values :
        (HasPrecommitQC(r1, v) /\ HasPrecommitQC(r2, w)) => v = w

\* The message-level weakening of J: every conjunct of J0 that reads only the
\* message sets. J => J0 => Msg_J0, and NoConflict reads only the message sets,
\* so Msg_J0 => NoConflict implies J => NoConflict.
Msg_J0 ==
    /\ prevotes \subseteq [s: Honest, r: Rounds, v: Values \cup {Nil}]
    /\ precommits \subseteq [s: Honest, r: Rounds, v: Values \cup {Nil}]
    /\ byzPrevotes \subseteq [s: Byzantine, r: Rounds, v: Values]
    /\ byzPrecommits \subseteq [s: Byzantine, r: Rounds, v: Values]
    /\ Inv_SingleSlotUniqueness
    /\ Inv_PrecommitJustified
    /\ Inv_PrevoteRespectsPriorPrecommit

Safety == NoConflict /\ Inv_QuorumBarrier /\ Inv_Agreement

----------------------------------------------------------------------------
(* Generators. Each is a superset of what TypeOK /\ J0 allows (J0 is a
   conjunct of every Jk), so (generator /\ TypeOK /\ Jk) = (TypeOK /\ Jk). *)

Slots == Honest \X Rounds
Rec(p, x) == [s |-> p[1], r |-> p[2], v |-> x]

\* Single-slot message sets: at most one record per (validator, round).
\* Superset of {S \subseteq [s: Honest, r: Rounds, v: Values \cup {Nil}] :
\* S single-slot}, the sets TypeOK /\ Inv_SingleSlotUniqueness allow.
RECURSIVE SlotSets(_, _)
SlotSets(S, opt) ==
    IF S = {} THEN {{}}
    ELSE LET p    == CHOOSE q \in S : TRUE
             rest == SlotSets(S \ {p}, opt)
         IN { X \cup Y : X \in ({{}} \cup { {Rec(p, x)} : x \in opt[p] }), Y \in rest }

PrevoteOpt   == [p \in Slots |-> Values \cup {Nil}]
\* Inv_PrecommitJustified: a value precommit needs a prevote QC in its round.
PrecommitOpt == [p \in Slots |-> {Nil} \cup { v \in Values : HasPrevoteQC(p[2], v) }]

PrevoteSets == SlotSets(Slots, PrevoteOpt)

LockOpts == {<<Nil, -1>>, <<LockedUnknown, -2>>} \cup (Values \X Rounds)

\* Inv_ProofHist, per validator.
ProofHistOpts(n) ==
    { g \in [Rounds -> {-1} \cup Rounds] :
        \A r \in Rounds : g[r] # -1 =>
            /\ OwnPrevote(n, r) \in Values
            /\ g[r] < r
            /\ HasPrevoteQC(g[r], OwnPrevote(n, r)) }

FullByzSet == { [s |-> b, r |-> r, v |-> v] : b \in Byzantine, r \in Rounds, v \in Values }

\* Everything after the Byzantine sets. Conjuncts are ordered so that TLC prunes
\* as soon as the variables a filter reads are bound. A filter is applied only
\* when it is a conjunct of the Jk being checked (k >= 1: lock conjuncts;
\* k >= 2: round discipline), so the generator stays exact for that Jk.
\* dec = "any": decided ranges over its type; dec = "nil": decided is Nil
\* everywhere (the decision-erased projection, used with no precommit QCs;
\* see the README, section "Decision part").
GenHonest(k, dec) ==
    /\ prevotes \in PrevoteSets
    /\ precommits \in SlotSets(Slots, PrecommitOpt)
    /\ Inv_PrevoteRespectsPriorPrecommit
    /\ pvProofHist \in { f \in [Honest -> UNION { ProofHistOpts(n) : n \in Honest }] :
                           \A n \in Honest : f[n] \in ProofHistOpts(n) }
    /\ \E lk \in [Honest -> LockOpts] :
         /\ lockedVal   = [n \in Honest |-> lk[n][1]]
         /\ lockedRound = [n \in Honest |-> lk[n][2]]
    /\ (k >= 1) => (Inv_LockProvenance /\ Inv_LockMaxPrecommit)
    /\ curRound \in [Honest -> Rounds]
    /\ rMaxSigned \in [Honest -> {-1} \cup Rounds]
    /\ (k >= 2) =>
         \A n \in Honest :
           /\ rMaxSigned[n] <= curRound[n]
           /\ \A m \in prevotes   : m.s = n => m.r <= rMaxSigned[n]
           /\ \A m \in precommits : m.s = n => m.r <= rMaxSigned[n]
    /\ step \in [Honest -> StepSet]
    /\ (k >= 2) => Inv_RoundDiscipline
    /\ IF dec = "any" THEN decided \in [Honest -> Values \cup {Nil}]
                      ELSE decided = [n \in Honest |-> Nil]

MaxByz ==
    /\ byzPrevotes   = FullByzSet
    /\ byzPrecommits = FullByzSet

AnyByz ==
    /\ byzPrevotes   \in SUBSET FullByzSet
    /\ byzPrecommits \in SUBSET FullByzSet

IndInit_J0 == MaxByz /\ GenHonest(0, "any") /\ J0
IndInit_J1 == MaxByz /\ GenHonest(1, "any") /\ J1
IndInit_J2 == MaxByz /\ GenHonest(2, "any") /\ J2
IndInit_J3 == MaxByz /\ GenHonest(2, "any") /\ J3

IndInitAnyByz_J3 == AnyByz /\ GenHonest(2, "any") /\ J3

\* Obligation (1): the core's Init, and its max-adversary variant.
InitMaxByz ==
    /\ curRound     = [n \in Honest |-> 0]
    /\ step         = [n \in Honest |-> "PROPOSE"]
    /\ lockedVal    = [n \in Honest |-> Nil]
    /\ lockedRound  = [n \in Honest |-> -1]
    /\ rMaxSigned   = [n \in Honest |-> -1]
    /\ prevotes     = {}
    /\ precommits   = {}
    /\ pvProofHist  = [n \in Honest |-> [r \in Rounds |-> -1]]
    /\ decided      = [n \in Honest |-> Nil]
    /\ MaxByz

\* Obligation (3) at the message level: every message configuration allowed by
\* Msg_J0 (the other variables are fixed; NoConflict does not read them).
MsgInit ==
    /\ MaxByz
    /\ prevotes \in PrevoteSets
    /\ precommits \in SlotSets(Slots, PrecommitOpt)
    /\ Msg_J0
    /\ curRound     = [n \in Honest |-> 0]
    /\ step         = [n \in Honest |-> "PROPOSE"]
    /\ lockedVal    = [n \in Honest |-> Nil]
    /\ lockedRound  = [n \in Honest |-> -1]
    /\ rMaxSigned   = [n \in Honest |-> -1]
    /\ pvProofHist  = [n \in Honest |-> [r \in Rounds |-> -1]]
    /\ decided      = [n \in Honest |-> Nil]

\* Planted bug (review of S1, 2026-11-29): the precommit guard counts only Warp
\* signers. Used through the config override
\*     HonestPrecommitAndLock <- MutPrecommitAndLock
\* by the *_mutant configs. Otherwise identical to the core's action.
MutPrecommitAndLock(n, v) ==
    LET r  == curRound[n]
        u  == lockedVal[n]
        rl == lockedRound[n]
        pv == OwnPrevote(n, r)
    IN
    /\ n \in Honest
    /\ v \in Values
    /\ u # LockedUnknown
    /\ step[n] = "PREVOTE"
    /\ OwnPrecommit(n, r) = ABSENT
    /\ Cardinality(PrevoteSigners(r, v) \cap Warp) >= qw
    /\ r > rl
    /\ \/ (/\ (u = Nil /\ rl = -1) \/ (u = v /\ rl >= 0)
           /\ pv \in {Nil, v})
       \/ (/\ pv = v
           /\ PriorRoundUnlockProofValid(n, r, v, pvProofHist[n][r]))
       \/ (UNSAFE_UNLOCK /\ u \in Values /\ v # u)
    /\ precommits'  = precommits \cup {[s |-> n, r |-> r, v |-> v]}
    /\ lockedVal'   = [lockedVal EXCEPT ![n] = v]
    /\ lockedRound' = [lockedRound EXCEPT ![n] = r]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PRECOMMIT"]
    /\ UNCHANGED <<curRound, prevotes, pvProofHist, decided, byzPrevotes, byzPrecommits>>

\* For checks that look at the initial states only.
NoStep == UNCHANGED vars

\* Symmetry: honest validators per axis, and values. Every definition above and
\* in the core is invariant under these permutations.
HonestSymmetry ==
    Permutations(Honest \cap Warp) \cup Permutations(Honest \cap Weft) \cup Permutations(Values)
=============================================================================
