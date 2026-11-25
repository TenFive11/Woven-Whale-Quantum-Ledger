--------------------------- MODULE Mu5Fixed ---------------------------------
EXTENDS Integers, FiniteSets   \* was Naturals: the unary minus in -1 needs Integers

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

\* 5. Terminal Commit(v) or Terminal Unask("MU") - append-only, irreversible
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
    /\ \/ prevotes'   = prevotes   \cup {[node |-> n, r |-> r, val |-> v]} /\ UNCHANGED precommits
       \/ precommits' = precommits \cup {[node |-> n, r |-> r, val |-> v]} /\ UNCHANGED prevotes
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

\* ---- Added for model checking; not in the pasted text ----
Next ==
    \/ \E n \in Nodes, v \in Values : HonestPrevoteVal(n, v) \/ HonestPrecommitVal(n, v)
    \/ \E n \in Nodes : HonestPrevoteMu(n) \/ HonestPrecommitMu(n) \/ HonestAdvanceRound(n)
    \/ \E n \in Nodes, r \in 0..MaxRound, v \in Values : HonestDecideVal(n, r, v)
    \/ \E n \in Nodes, r \in 0..MaxRound : HonestDecideMu(n, r)
    \/ \E n \in Nodes, r \in 0..MaxRound, v \in Values \cup {"Nil", "MU"} : ByzVote(n, r, v)

Spec == Init /\ [][Next]_vars

\* A stutter once every honest validator has decided, so that TLC's deadlock check reports only
\* states in which someone is undecided and nothing at all can happen.
Terminated == (\A n \in Honest : decided[n] # "UNDECIDED") /\ UNCHANGED vars
SpecT == Init /\ [][Next \/ Terminated]_vars

TypeOK ==
    /\ round \in [Nodes -> 0..MaxRound]
    /\ lockRound \in [Nodes -> {-1} \cup (0..MaxRound)]
    /\ lockVal \in [Nodes -> Values \cup {"Nil"}]
    /\ decided \in [Nodes -> Values \cup {"MU", "UNDECIDED"}]
    /\ contacts \in [Nodes -> 0..5]

\* A state from which, with no Byzantine validator, nothing can ever be decided, however many
\* more rounds there are: nobody may prevote a value again (the cap), the unlocked validators are
\* not a Mu quorum (and locks are never released), and no certificate is left to act on.
Wedged ==
    /\ Byz = {}
    /\ \A n \in Nodes : decided[n] = "UNDECIDED" /\ contacts[n] >= 4
    /\ ~IsMuQC({n \in Nodes : lockRound[n] = -1})
    /\ \A r \in 0..MaxRound : ~MuPrecommitQC(r) /\ ~MuPrevoteQC(r)
    /\ \A r \in 0..MaxRound, v \in Values :
          /\ ~PrecommitQuorum(r, v)
          /\ PrevoteQuorum(r, v) => \A n \in Nodes : round[n] > r \/ HasPrecommitted(n, r)
NotWedged == ~Wedged

\* Search bounds for counterexample hunts (a trace found under a bound is a trace of the spec).
VotesOnlyInLastRound == \A m \in prevotes \cup precommits : m.r = MaxRound
\* Tighter: nobody votes before every honest validator has reached the last round.
VotesAfterEveryoneArrived ==
    /\ VotesOnlyInLastRound
    /\ (prevotes \cup precommits # {}) => \A n \in Honest : round[n] = MaxRound
===============================================================================
