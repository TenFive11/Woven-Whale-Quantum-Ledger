----------------------- MODULE WovenP2_InductiveLocal -----------------------
(*
 * Obligation (2) for one validator, with every other validator abstracted to
 * the certificates that exist. Used with ONE honest validator
 * (Warp = {w1}, Weft = {e1}, Byzantine = {e1}) and the definition overrides
 *
 *     HasPrevoteQC   <- LocPVQC
 *     HasPrecommitQC <- LocPCQC
 *
 * in the config, so every core action and every conjunct of J reads the
 * certificates from the free variables qcPV and qcPC instead of counting
 * signers. The initial predicate ranges over EVERY pair of certificate sets.
 * QCGrow adds one certificate; it stands for any other validator's vote
 * (honest or Byzantine) completing a quorum.
 *
 * Why this covers every roster and Byzantine set (argued in
 * docs/research/probes/s1-induction/README.md, section "Decomposition"):
 *   J is a conjunction over honest n of J_n, where J_n reads n's variables,
 *   n's own messages and the certificate predicates, and reads the
 *   certificates only positively; every honest action of n changes only n's
 *   variables and adds n's own message; its guard reads other validators only
 *   through the certificate predicates; Byzantine actions change only the
 *   certificate predicates, and only by adding certificates.
 *)
EXTENDS WovenP2_Inductive

VARIABLES qcPV, qcPC

allVars == <<vars, qcPV, qcPC>>

LocPVQC(r, v) == v \in Values /\ <<r, v>> \in qcPV
LocPCQC(r, v) == v \in Values /\ <<r, v>> \in qcPC

QCGrow ==
    \E r \in Rounds, v \in Values :
        \/ /\ <<r, v>> \notin qcPV
           /\ qcPV' = qcPV \cup {<<r, v>>}
           /\ UNCHANGED <<vars, qcPC>>
        \/ /\ <<r, v>> \notin qcPC
           /\ qcPC' = qcPC \cup {<<r, v>>}
           /\ UNCHANGED <<vars, qcPV>>

LocNext == (Next /\ UNCHANGED <<qcPV, qcPC>>) \/ QCGrow

QCSets ==
    /\ qcPV \in SUBSET (Rounds \X Values)
    /\ qcPC \in SUBSET (Rounds \X Values)

LocInit_J0 == QCSets /\ MaxByz /\ GenHonest(0, "any") /\ J0
LocInit_J1 == QCSets /\ MaxByz /\ GenHonest(1, "any") /\ J1
LocInit_J2 == QCSets /\ MaxByz /\ GenHonest(2, "any") /\ J2
LocInit_J3 == QCSets /\ MaxByz /\ GenHonest(2, "any") /\ J3

\* The decision-erased projection (README, section "Decision part"): no
\* precommit certificates and no decisions, so HonestDecide is disabled, and
\* certificates grow only as prevote certificates. Used for larger rounds.
QCGrowPV ==
    \E r \in Rounds, v \in Values :
        /\ <<r, v>> \notin qcPV
        /\ qcPV' = qcPV \cup {<<r, v>>}
        /\ UNCHANGED <<vars, qcPC>>
LocNextNoDec == (Next /\ UNCHANGED <<qcPV, qcPC>>) \/ QCGrowPV
LocInitNoDec_J2 ==
    /\ qcPV \in SUBSET (Rounds \X Values)
    /\ qcPC = {}
    /\ MaxByz /\ GenHonest(2, "nil") /\ J2

\* Obligation (1) in the local model: Init with any certificate sets.
LocInitCore == QCSets /\ InitMaxByz

\* Split of the erased initial states for runs that would pass the time cap:
\* the prevote certificates in round 0. With two values, the split {v2}
\* is the image of {v1} under the value symmetry (J and Next are symmetric), so
\* the three parts {}, {v1} and {v1, v2} cover every case.
Part0(S) == { x[2] : x \in { y \in qcPV : y[1] = 0 } } = S
LocInitNoDecPart_J2(S) ==
    /\ qcPV \in SUBSET (Rounds \X Values)
    /\ Part0(S)
    /\ qcPC = {}
    /\ MaxByz /\ GenHonest(2, "nil") /\ J2
LocInitNoDecP0_J2 == LocInitNoDecPart_J2({})
LocInitNoDecP1_J2 == LocInitNoDecPart_J2({CHOOSE v \in Values : TRUE})
LocInitNoDecP2_J2 == LocInitNoDecPart_J2(Values)
\* One step from the initial states only, so that a part's successors (which
\* may fall in another part) are checked for J2 but not explored further.
LocNextNoDecOneStep == TLCGet("level") = 1 /\ LocNextNoDec

LocNoStep == UNCHANGED allVars

\* Sanity check that the config's overrides are in force: with them this holds
\* in every state; without them it fails, since qcPV is free.
OverrideCheck ==
    \A r \in Rounds, v \in Values :
        /\ HasPrevoteQC(r, v)   <=> (<<r, v>> \in qcPV)
        /\ HasPrecommitQC(r, v) <=> (<<r, v>> \in qcPC)

LocSymmetry == Permutations(Values)
=============================================================================
