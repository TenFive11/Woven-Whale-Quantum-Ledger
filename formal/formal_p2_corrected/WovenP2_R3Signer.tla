-------------------------- MODULE WovenP2_R3Signer --------------------------
(*
 * R3-CORE, the core side (owner ruling of 2026-11-30, "Phase 3 binding decisions" item 7).
 * Register: docs/research/refinement/register.md. Configs and logs:
 * docs/research/refinement/r3/.
 *
 * WovenP2_Core.tla is unchanged; this module only adds a refinement mapping.
 *
 * Claim checked: every honest validator of the core, as a signer, refines the slot discipline
 * of SignerIface, the one-key signer interface that formal/witness_fence/WitnessFenceR3.tla
 * checks the witness fence against:
 *   Sign(p): a new (slot, value) pair only at a slot above every slot the key already signed
 *            (one signature per slot; the slots in signing order); re-signing a pair already
 *            signed is a stutter (the same message).
 * The fence side adds a certificate clause (only a pair that three witnesses certified is
 * signed). The core has no witnesses (WovenP2_Core.tla line 21), so the core side checks
 * SignerIface with the certificate hidden: the slot clauses below are textually the slot
 * clauses of IfSign in WitnessFenceR3.tla.
 *
 * The mapping. Validator n's prevote at round r is slot 2r, its precommit at round r is slot
 * 2r + 1; the value is the vote's value, Nil included.
 *   sigsBar[n] == { (2r, v) : [s |-> n, r |-> r, v |-> v] \in prevotes }
 *                 \cup { (2r + 1, v) : [s |-> n, r |-> r, v |-> v] \in precommits }
 *
 * What the pair of checks gives (the R3-CORE composition, Argued in the register):
 * the core's safety theorems use, of an honest validator's signatures, only properties that
 * follow from its own guards; the slot discipline is the part of those guards that a second
 * copy of the key could break. The fence delivers the slot discipline for a key with several
 * copies (WitnessFenceR3), and the core's honest validators satisfy it (this module). The vote
 * rules themselves (lock, unlock proof) are the signer's (R1-SIGNER), not the fence's.
 *
 * BROKEN_MAP selects a deliberately wrong mapping (negative control; must FAIL):
 *   "none"  : the mapping above;
 *   "merge" : prevote and precommit of one round mapped to one slot.
 *)
EXTENDS WovenP2_Core

CONSTANT BROKEN_MAP

ASSUME BROKEN_MAP \in {"none", "merge"}

PvSlot(r) == IF BROKEN_MAP = "merge" THEN r ELSE 2 * r
PcSlot(r) == IF BROKEN_MAP = "merge" THEN r ELSE 2 * r + 1

sigsBar == [n \in Honest |->
              { <<PvSlot(m.r), m.v>> : m \in { x \in prevotes : x.s = n } }
              \cup { <<PcSlot(m.r), m.v>> : m \in { x \in precommits : x.s = n } }]

\* ---- SignerIface, slot clauses (keep identical to IfSign in WitnessFenceR3.tla) -----------
IfSignSlots(S, p, S2) ==
  /\ p \notin S
  /\ \A q \in S : q[1] < p[1]
  /\ S2 = S \cup {p}

IfStep(n) ==
  \/ sigsBar'[n] = sigsBar[n]
  \/ \E p \in { <<k, v>> : k \in {PvSlot(r) : r \in Rounds} \cup {PcSlot(r) : r \in Rounds},
                           v \in Values \cup {Nil} } :
       IfSignSlots(sigsBar[n], p, sigsBar'[n])

\* At most one validator signs in one core step; IfStep for every honest validator says each
\* of them either keeps its signature set or adds one pair in slot order.
IfInit == \A n \in Honest : sigsBar[n] = {}
IfSpec == IfInit /\ [][\A n \in Honest : IfStep(n)]_sigsBar

=============================================================================
