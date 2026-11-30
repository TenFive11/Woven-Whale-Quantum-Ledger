---------------------------- MODULE WovenP2_S1Mu ----------------------------
(*
 * S1-P10, proof side (2026-11-30). The Mu historical invariant for the
 * withdrawal modules WovenP2_Unask and WovenP2_UnaskCrash, written as TLA+ so
 * that bounded TLC runs can corroborate the written argument in
 * docs/research/probes/s1-induction/proof-p10.md. Nothing here is a proof:
 * TLC results are "Model-checked within bounds" at the constants of each
 * config. No module that this one extends is changed.
 *
 * Contents:
 *   - JMu: the repository proof's J (WovenP2_Inductive.tla, J3) with C5
 *     restricted to later prevotes for a question value (I3Q of the external
 *     proof), plus Inv_MuNeedsCertificates (WovenP2_Unask.tla:127-129).
 *   - The owner's candidate, as two named formulas (OwnerMu_PV, OwnerMu_F1).
 *   - MuRegime: the certificate mode and fault conditions P10 covers.
 *   - An exact generator of the JMu states (with the Byzantine ballot full,
 *     which is the only Byzantine state USpec and UCSpec ever reach), for
 *     counterexample-to-induction runs, and one planted fault for a control.
 *
 * WovenP2_Inductive.tla is not extended because it and WovenP2_Unask.tla both
 * define HonestSymmetry. The two conjuncts and the generator needed from it
 * are copied below under new names, with their source lines.
 *)
EXTENDS WovenP2_UnaskCrash

----------------------------------------------------------------------------
(* Hypotheses, as formulas (not ASSUMEs: see proof-p08.md and assumptions.md) *)

\* H1 of the repository proof (proof.md:36): finite, naturals, 0 included.
S1_H1 == IsFiniteSet(Rounds) /\ Rounds \subseteq Nat /\ 0 \in Rounds
\* H1' (proof-p08.md): H1 without finiteness. Rounds = Nat satisfies it.
S1_H1prime == Rounds \subseteq Nat /\ 0 \in Rounds
\* H2 of the repository proof (proof.md:40).
S1_H2 == UNSAFE_UNLOCK = FALSE

BothAxesSafe ==
    /\ Cardinality(Byzantine \cap Warp) <= fw
    /\ Cardinality(Byzantine \cap Weft) <= fe

\* The regimes covered by proof-p10.md. "none" is never covered.
MuRegime ==
    \/ (CERT_MODE = "both"   /\ DisjunctiveFaultBound)
    \/ (CERT_MODE = "either" /\ BothAxesSafe)

----------------------------------------------------------------------------
(* Conjuncts *)

\* Copy of Inv_PrecommitJustified (WovenP2_Inductive.tla:48-49). C4.
S1Mu_PrecommitJustified ==
    \A m \in precommits : (m.v \in Values) => HasPrevoteQC(m.r, m.v)

\* Copy of Inv_ProofHist (WovenP2_Inductive.tla:54-60). C2.
S1Mu_ProofHist ==
    /\ pvProofHist \in [Honest -> [Rounds -> {-1} \cup Rounds]]
    /\ \A n \in Honest, r \in Rounds :
         pvProofHist[n][r] # -1 =>
           /\ OwnPrevote(n, r) \in Values
           /\ pvProofHist[n][r] < r
           /\ HasPrevoteQC(pvProofHist[n][r], OwnPrevote(n, r))

\* C5Q (I3Q of the external proof): Inv_PrevoteRespectsPriorPrecommit
\* (WovenP2_Core.tla:317-323) for a later prevote whose value is a question
\* value. The earlier precommit may be for any value, Mu included.
Inv_PrevoteRespectsPriorPrecommitQ ==
    \A h \in Honest, r0, r \in Rounds, v \in Values, w \in Question :
        (/\ [s |-> h, r |-> r0, v |-> v] \in precommits
         /\ [s |-> h, r |-> r,  v |-> w] \in prevotes
         /\ r > r0
         /\ w # v)
        => \E vr \in Rounds : r0 <= vr /\ vr < r /\ HasPrevoteQC(vr, w)

\* The candidate invariant. Inductive in every CERT_MODE (proof-p10.md, Theorem M2);
\* the mode and the fault bound enter only through F1.
JMu ==
    /\ TypeOK
    /\ S1Mu_ProofHist
    /\ Inv_SingleSlotUniqueness
    /\ S1Mu_PrecommitJustified
    /\ Inv_PrevoteRespectsPriorPrecommitQ
    /\ Inv_LockProvenance
    /\ Inv_LockMaxPrecommit
    /\ Inv_RoundDiscipline
    /\ Inv_DecideProvenance
    /\ Inv_MuNeedsCertificates

\* The owner's candidate, literally: an honest Mu prevote in r has every
\* earlier round certified failed ...
OwnerMu_PV ==
    \A m \in prevotes :
        m.v = Mu => \A k \in Rounds : k < m.r => RoundCertifiedFailed(k)

\* ... and a certified-failed round has no precommit certificate for a value
\* (F1 of the external proof; the same formula as Inv_FailedRoundHasNoQC).
OwnerMu_F1 ==
    \A k \in Rounds, x \in Values : RoundCertifiedFailed(k) => ~HasPrecommitQC(k, x)

OwnerMuCandidate == OwnerMu_PV /\ OwnerMu_F1

NoConflictMu ==
    \A r1, r2 \in Rounds, v, w \in Values :
        (HasPrecommitQC(r1, v) /\ HasPrecommitQC(r2, w)) => v = w

MuSafety == Inv_QuorumBarrier /\ NoConflictMu /\ Inv_Agreement

\* The Byzantine ballot of UInit (WovenP2_Unask.tla:105-106). No action of UNext or
\* UCNext changes it.
ByzFull ==
    /\ byzPrevotes   = FullByz("prevote")
    /\ byzPrecommits = FullByz("precommit")

----------------------------------------------------------------------------
(* Generator of the JMu states with ByzFull (copy of WovenP2_Inductive.tla:117-171,
   GenHonest(2, "any"), with C5 replaced by C5Q and the filter
   Inv_MuNeedsCertificates added). Every filter is a conjunct of JMu or is
   implied by TypeOK /\ JMu, so IndInitMu is exactly ByzFull /\ JMu over the
   constants' type domain (Argued by inspection, as for the repository's
   generators). *)

S1MuSlots == Honest \X Rounds
S1MuRec(p, x) == [s |-> p[1], r |-> p[2], v |-> x]

RECURSIVE S1MuSlotSets(_, _)
S1MuSlotSets(S, opt) ==
    IF S = {} THEN {{}}
    ELSE LET p    == CHOOSE q \in S : TRUE
             rest == S1MuSlotSets(S \ {p}, opt)
         IN { X \cup Y : X \in ({{}} \cup { {S1MuRec(p, x)} : x \in opt[p] }), Y \in rest }

S1MuPrevoteOpt   == [p \in S1MuSlots |-> Values \cup {Nil}]
S1MuPrecommitOpt == [p \in S1MuSlots |-> {Nil} \cup { v \in Values : HasPrevoteQC(p[2], v) }]

S1MuLockOpts == {<<Nil, -1>>, <<LockedUnknown, -2>>} \cup (Values \X Rounds)

S1MuProofHistOpts(n) ==
    { g \in [Rounds -> {-1} \cup Rounds] :
        \A r \in Rounds : g[r] # -1 =>
            /\ OwnPrevote(n, r) \in Values
            /\ g[r] < r
            /\ HasPrevoteQC(g[r], OwnPrevote(n, r)) }

GenHonestMu ==
    /\ prevotes \in S1MuSlotSets(S1MuSlots, S1MuPrevoteOpt)
    /\ precommits \in S1MuSlotSets(S1MuSlots, S1MuPrecommitOpt)
    /\ Inv_PrevoteRespectsPriorPrecommitQ
    /\ Inv_MuNeedsCertificates
    /\ pvProofHist \in { f \in [Honest -> UNION { S1MuProofHistOpts(n) : n \in Honest }] :
                           \A n \in Honest : f[n] \in S1MuProofHistOpts(n) }
    /\ \E lk \in [Honest -> S1MuLockOpts] :
         /\ lockedVal   = [n \in Honest |-> lk[n][1]]
         /\ lockedRound = [n \in Honest |-> lk[n][2]]
    /\ Inv_LockProvenance /\ Inv_LockMaxPrecommit
    /\ curRound \in [Honest -> Rounds]
    /\ rMaxSigned \in [Honest -> {-1} \cup Rounds]
    /\ \A n \in Honest :
         /\ rMaxSigned[n] <= curRound[n]
         /\ \A m \in prevotes   : m.s = n => m.r <= rMaxSigned[n]
         /\ \A m \in precommits : m.s = n => m.r <= rMaxSigned[n]
    /\ step \in [Honest -> StepSet]
    /\ Inv_RoundDiscipline
    /\ decided \in [Honest -> Values \cup {Nil}]

IndInitMu == ByzFull /\ GenHonestMu /\ JMu

\* Planted fault for the counterexample-to-induction control: the Mu prevote
\* without its MuVotable guard. Used through the config override
\*     HonestPrevoteMu <- MutPrevoteMu
MutPrevoteMu(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PROPOSE"
    /\ OwnPrevote(n, r) = ABSENT
    /\ prevotes'    = prevotes \cup {[s |-> n, r |-> r, v |-> Mu]}
    /\ pvProofHist' = [pvProofHist EXCEPT ![n][r] = -1]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PREVOTE"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, precommits, decided, byzPrevotes, byzPrecommits>>

\* Second planted fault: the Mu prevote keeps r >= MU_MIN_ROUND and drops only the
\* certificate half of MuVotable (every earlier round certified failed). Used through
\*     HonestPrevoteMu <- MutPrevoteMuCert
\* so that a CTI, if found, is one the certificate half of C10 catches.
MutPrevoteMuCert(n) ==
    LET r == curRound[n] IN
    /\ n \in Honest
    /\ lockedVal[n] # LockedUnknown
    /\ step[n] = "PROPOSE"
    /\ OwnPrevote(n, r) = ABSENT
    /\ r >= MU_MIN_ROUND
    /\ prevotes'    = prevotes \cup {[s |-> n, r |-> r, v |-> Mu]}
    /\ pvProofHist' = [pvProofHist EXCEPT ![n][r] = -1]
    /\ rMaxSigned'  = [rMaxSigned EXCEPT ![n] = IF r > @ THEN r ELSE @]
    /\ step'        = [step EXCEPT ![n] = "PREVOTE"]
    /\ UNCHANGED <<curRound, lockedVal, lockedRound, precommits, decided, byzPrevotes, byzPrecommits>>

\* The repository proof's J (WovenP2_Inductive.tla J3), for the control that shows
\* C5 itself is not an invariant of USpec (an honest validator may prevote Mu
\* against its own earlier precommit with no prevote certificate for Mu in between).
J3Core ==
    /\ TypeOK
    /\ S1Mu_ProofHist
    /\ Inv_SingleSlotUniqueness
    /\ S1Mu_PrecommitJustified
    /\ Inv_PrevoteRespectsPriorPrecommit
    /\ Inv_LockProvenance
    /\ Inv_LockMaxPrecommit
    /\ Inv_RoundDiscipline
    /\ Inv_DecideProvenance
=============================================================================
