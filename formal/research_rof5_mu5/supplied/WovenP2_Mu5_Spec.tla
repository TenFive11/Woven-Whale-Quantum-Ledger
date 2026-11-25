(* SUPERSEDED - FOUND UNSOUND AS WRITTEN. Kept for the record, not deleted (owner's
   decision of 2026-11-25). This is the module as pasted with the ROF-5 / MU-5 material
   of 2026-11-24, verbatim below this comment. It cannot be checked as written (see
   formal/research_rof5_mu5/README.md for the TLC result). Use instead:
   formal/research_rof5_mu5/Mu5WithNext.tla and Mu5Fixed.tla (made checkable; TLC then finds a no-fault wedge, so the capped-Mu mechanism is not for consensus).
   Assessment: docs/research/rof5-mu5-assessment.md. Research only: not in the testnet,
   the app or the canonical consensus spec. *)
--------------------------- MODULE WovenP2_Mu5_Spec ---------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS
    Warp, Weft,           \* Dual-axis validator sets
    Byz,                  \* Byzantine validator subset (Byz \subseteq Warp \cup Weft)
    Values,               \* Non-empty proposal values ("MU" and "Nil" \notin Values)
    MaxRound,             \* Bound for TLC (e.g., 4 for 5 contacts: rounds 0..4)
    MuContactThreshold,   \* 5th contact => round >= 4 (set to 0 to test mu0)
    MuQuorumMode          \* "BOTH" (safe default) | "EITHER" (weak/negative control)

ASSUME "MU" \notin Values /\ "Nil" \notin Values

Nodes  == Warp \cup Weft
Honest == Nodes \ Byz

\* Standard BFT quorum predicate per axis (> 2/3)
AxisQuorum(S, A) == S \subseteq A /\ 3 * Cardinality(S) > 2 * Cardinality(A)

\* Commit requires BOTH Warp and Weft quorums
IsCommitQC(S) == AxisQuorum(S \cap Warp, Warp) /\ AxisQuorum(S \cap Weft, Weft)

\* MuQC quorum mode (parametric so TLC can test BOTH vs EITHER directly)
IsMuQC(S) ==
    IF MuQuorumMode = "BOTH"
    THEN AxisQuorum(S \cap Warp, Warp) /\ AxisQuorum(S \cap Weft, Weft)
    ELSE AxisQuorum(S \cap Warp, Warp) \/ AxisQuorum(S \cap Weft, Weft)

VARIABLES
    round,        \* [Nodes -> 0..MaxRound]
    lockRound,    \* [Nodes -> {-1} \cup (0..MaxRound)]
    lockVal,      \* [Nodes -> Values \cup {"Nil"}]
    prevotes,     \* Set of [node, r, val \in Values \cup {"Nil", "MU"}]
    precommits,   \* Set of [node, r, val \in Values \cup {"Nil", "MU"}]
    decided,      \* [Nodes -> Values \cup {"MU", "UNDECIDED"}]
    contacts      \* [Nodes -> 0..5] local contact counter (Rule of 5 cap)

vars == <<round, lockRound, lockVal, prevotes, precommits, decided, contacts>>

Init ==
    /\ round      = [n \in Nodes |-> 0]
    /\ lockRound  = [n \in Nodes |-> -1]
    /\ lockVal    = [n \in Nodes |-> "Nil"]
    /\ prevotes   = {}
    /\ precommits = {}
    /\ decided    = [n \in Nodes |-> "UNDECIDED"]
    /\ contacts   = [n \in Nodes |-> 0]

\* Has a node already cast a vote at (r, step)?
HasPrevoted(n, r)   == \E m \in prevotes   : m.node = n /\ m.r = r
HasPrecommitted(n,r)== \E m \in precommits : m.node = n /\ m.r = r

\* Quorum helpers
PrevoteQuorum(r, v)   == IsCommitQC({m.node : m \in {x \in prevotes   : x.r = r /\ x.val = v}})
PrecommitQuorum(r, v) == IsCommitQC({m.node : m \in {x \in precommits : x.r = r /\ x.val = v}})
MuPrevoteQC(r)        == IsMuQC({m.node     : m \in {x \in prevotes   : x.r = r /\ x.val = "MU"}})
MuPrecommitQC(r)      == IsMuQC({m.node     : m \in {x \in precommits : x.r = r /\ x.val = "MU"}})

\* 1. Honest Prevote (Contacts 1..4): respects lock and local cap (< 5)
HonestPrevoteVal(n, v) ==
    /\ n \in Honest /\ v \in Values
    /\ decided[n] = "UNDECIDED"
    /\ contacts[n] < 4                           \* Contacts 1..4 only (0..3)
    /\ ~HasPrevoted(n, round[n])
    /\ (lockRound[n] = -1 \/ lockVal[n] = v)     \* Lock-respect guard
    /\ prevotes' = prevotes \cup {[node |-> n, r |-> round[n], val |-> v]}
    /\ contacts' = [contacts EXCEPT ![n] = @ + 1]
    /\ UNCHANGED <<round, lockRound, lockVal, precommits, decided>>

\* 2. Honest Lock & Precommit on value v (never cleared by hitting contact cap)
HonestPrecommitVal(n, v) ==
    /\ n \in Honest /\ v \in Values
    /\ decided[n] = "UNDECIDED"
    /\ ~HasPrecommitted(n, round[n])
    /\ PrevoteQuorum(round[n], v)
    /\ lockRound'  = [lockRound EXCEPT ![n] = round[n]]
    /\ lockVal'    = [lockVal   EXCEPT ![n] = v]
    /\ precommits' = precommits \cup {[node |-> n, r |-> round[n], val |-> v]}
    /\ UNCHANGED <<round, prevotes, decided, contacts>>

\* 3. 5th-Contact Mu Prevote: strictly guarded by lock absence (NO unsafe unlock)
HonestPrevoteMu(n) ==
    /\ n \in Honest
    /\ decided[n] = "UNDECIDED"
    /\ round[n] >= MuContactThreshold            \* 5th contact gate (r >= 4)
    /\ ~HasPrevoted(n, round[n])
    /\ lockRound[n] = -1                         \* CRITICAL GUARD: never un-ask over a lock
    /\ prevotes' = prevotes \cup {[node |-> n, r |-> round[n], val |-> "MU"]}
    /\ contacts' = [contacts EXCEPT ![n] = IF @ < 5 THEN 5 ELSE @]
    /\ UNCHANGED <<round, lockRound, lockVal, precommits, decided>>

\* 4. Honest Precommit Mu: only after MuPrevoteQC AND still unlocked
HonestPrecommitMu(n) ==
    /\ n \in Honest
    /\ decided[n] = "UNDECIDED"
    /\ ~HasPrecommitted(n, round[n])
    /\ lockRound[n] = -1
    /\ MuPrevoteQC(round[n])
    /\ precommits' = precommits \cup {[node |-> n, r |-> round[n], val |-> "MU"]}
    /\ UNCHANGED <<round, lockRound, lockVal, prevotes, decided, contacts>>

\* 5. Terminal Commit(v) or Terminal Unask("MU") — append-only, irreversible
HonestDecideVal(n, r, v) ==
    /\ n \in Honest /\ v \in Values /\ decided[n] = "UNDECIDED"
    /\ PrecommitQuorum(r, v)
    /\ decided' = [decided EXCEPT ![n] = v]
    /\ UNCHANGED <<round, lockRound, lockVal, prevotes, precommits, contacts>>

HonestDecideMu(n, r) ==
    /\ n \in Honest /\ decided[n] = "UNDECIDED"
    /\ MuPrecommitQC(r)
    /\ decided' = [decided EXCEPT ![n] = "MU"]
    /\ UNCHANGED <<round, lockRound, lockVal, prevotes, precommits, contacts>>

\* 6. Advance round (capped at MaxRound; NEVER erases lockRound/lockVal)
HonestAdvanceRound(n) ==
    /\ n \in Honest /\ decided[n] = "UNDECIDED"
    /\ round[n] < MaxRound
    /\ round' = [round EXCEPT ![n] = @ + 1]
    /\ UNCHANGED <<lockRound, lockVal, prevotes, precommits, decided, contacts>>

\* 7. Byzantine equivocation (arbitrary votes within domain)
ByzVote(n, r, v) ==
    /\ n \in Byz /\ r \in 0..MaxRound /\ v \in Values \cup {"Nil", "MU"}
    /\ \/ prevotes'   = prevotes   \cup {[node |-> n, r |-> r, val |-> v]}
       \/ precommits' = precommits \cup {[node |-> n, r |-> r, val |-> v]}
    /\ UNCHANGED <<round, lockRound, lockVal, decided, contacts>>

\* --- Core Safety Invariants ---
Agreement ==
    \A n1, n2 \in Honest :
        (decided[n1] \in Values /\ decided[n2] \in Values) => decided[n1] = decided[n2]

NoCommitAndMu ==
    \A n1, n2 \in Honest :
        ~(decided[n1] \in Values /\ decided[n2] = "MU")

LockNeverDropped ==
    \A n \in Honest : lockRound[n] /= -1 => lockVal[n] \in Values
===============================================================================
