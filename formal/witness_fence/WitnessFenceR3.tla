--------------------------- MODULE WitnessFenceR3 ---------------------------
(*
 * R3-FENCE (owner ruling of 2026-11-30, "Phase 3 binding decisions" item 7): the witness fence
 * refines the signer interface that the consensus core assumes of an honest validator key.
 * Register: docs/research/refinement/register.md. Configs and logs:
 * docs/research/refinement/r3/.
 *
 * WitnessFence.tla is unchanged; this module only adds a refinement mapping, an auxiliary
 * invariant and a constant-level lemma.
 *
 * The abstraction (SignerIface below). One validator key. Its signing slots are totally
 * ordered (the fence folds height and signing slot into seq, WitnessFence.tla lines 12-14).
 *   cert  : the (slot, value) pairs a quorum certified (here: three witnesses gave a receipt);
 *   sigs  : the (slot, value) pairs the key signed.
 *   Certify(p): at most one certified value per slot (the quorum barrier of the fence);
 *   Sign(p):    only a certified pair (the fence's QC precondition: three receipts), and only
 *               at a slot above every slot already signed (one signature per slot, and the
 *               slots in signing order: the core's OwnPrevote/OwnPrecommit = ABSENT guards and
 *               rMaxSigned discipline, WovenP2_Core.tla).
 * Re-signing a pair already in sigs is a stutter of the abstraction (the same message).
 * Hiding cert, SignerIface is the one-key signing discipline that WovenP2_R3Signer.tla checks
 * the core's honest validators against. The two copies of SignerIface (here and there) are
 * the same formula over the mapped variables; keep them identical.
 *
 * The mapping. A fence operation v = [s, d] (OpVals) is slot v.s and value v.d. Reg (s = 0) is
 * the registration, not a signature, and maps to nothing.
 *   sigsBar == { (Slot(v), v.d) : v \in signed }
 *   certBar == { (Slot(v), v.d) : v \in OpVals, |{w : <<w, v>> \in acc}| >= Need }
 *
 * BROKEN_MAP selects a deliberately wrong mapping (negative controls; each must FAIL):
 *   "none"    : the mapping above;
 *   "quorum2" : certification from T - 1 = 2 receipts (the barrier needs the 3-of-4 overlap);
 *   "reverse" : slots in reverse seq order (the signing order clause must be exercised).
 *)
EXTENDS WitnessFence

CONSTANT BROKEN_MAP

ASSUME BROKEN_MAP \in {"none", "quorum2", "reverse"}

\* ---- R3-FENCE constant lemma (ruling item 7): |Q1|, |Q2| >= 3 of 4 gives |Q1 \cap Q2| >= 2,
\* and with |B_eff| <= 1 a witness outside B_eff is in the intersection. TLC evaluates both at
\* start-up over every subset of the four witnesses.
QuorumIntersection ==
  \A Q1, Q2 \in SUBSET Witnesses :
     (Cardinality(Q1) >= T /\ Cardinality(Q2) >= T) => Cardinality(Q1 \cap Q2) >= 2

GoodWitnessInIntersection ==
  \A Q1, Q2, B \in SUBSET Witnesses :
     (Cardinality(Q1) >= T /\ Cardinality(Q2) >= T /\ Cardinality(B) <= 1)
        => (Q1 \cap Q2) \ B # {}

ASSUME QuorumIntersection /\ GoodWitnessInIntersection

\* ---- the refinement mapping ---------------------------------------------------------------
Slot(v)   == IF BROKEN_MAP = "reverse" THEN MaxSeq + 1 - v.s ELSE v.s
Need      == IF BROKEN_MAP = "quorum2" THEN T - 1 ELSE T
Certified(v) == Cardinality({w \in Witnesses : <<w, v>> \in acc}) >= Need

sigsBar == { <<Slot(v), v.d>> : v \in signed }
certBar == { <<Slot(v), v.d>> : v \in {u \in OpVals : Certified(u)} }

\* ---- SignerIface over the mapped variables (keep identical to WovenP2_R3Signer.tla) --------
IfPairs == (1..MaxSeq) \X Ops

IfCertify(p) ==
  /\ p \notin certBar
  /\ \A q \in certBar : q[1] = p[1] => q = p
  /\ certBar' = certBar \cup {p}
  /\ sigsBar' = sigsBar

IfSign(p) ==
  /\ p \in certBar
  /\ p \notin sigsBar
  /\ \A q \in sigsBar : q[1] < p[1]
  /\ sigsBar' = sigsBar \cup {p}
  /\ certBar' = certBar

IfInit == sigsBar = {} /\ certBar = {}
IfNext == \E p \in IfPairs : IfCertify(p) \/ IfSign(p)
IfSpec == IfInit /\ [][IfNext]_<<sigsBar, certBar>>

\* ---- auxiliary invariant: every copy's recorded state is a signed operation or the
\* registration. With one signature per slot it makes the signed history a single chain: the
\* operation at slot n + 1 was requested by a copy whose recorded state is THE signed operation
\* at slot n (Request takes last[c].s + 1), so the history across all copies is the history of
\* one signer that crashed and restarted, never of two diverging signers.
BaseSigned == \A c \in Copies : last[c] \in signed \cup {Reg, Empty}

\* The pending request of a live copy extends its recorded state by exactly one slot.
PendingExtends == \A c \in Copies : pending[c] \in OpVals => pending[c].s = last[c].s + 1

=============================================================================
