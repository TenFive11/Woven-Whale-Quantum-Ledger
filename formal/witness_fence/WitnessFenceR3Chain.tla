------------------------ MODULE WitnessFenceR3Chain ------------------------
(*
 * R3-FENCE, the chain clause (review R-123, items I1 and M4). Register:
 * docs/research/refinement/register.md, row R3-F.3. Configs and logs:
 * docs/research/refinement/r3/.
 *
 * WitnessFence.tla and WitnessFenceR3.tla are unchanged. This module adds one ghost variable,
 * `parent`, and checks the claim "the signed history is one chain" directly instead of deriving
 * it from BaseSigned, PendingExtends and NoConflict by induction.
 *
 * parent: every pair <<op, base>> such that some copy held op as its pending request while its
 * recorded state was base. It is written whenever a copy's pending request changes to an
 * operation: by Request (base = the copy's recorded state) and by Clone (the clone takes both
 * the first copy's recorded state and its pending request). No other action sets a pending
 * operation.
 *
 * Checked:
 *  - SignedChain: every signed operation has a parent pair; each parent of a signed operation at
 *    slot s is the registration (s = 1) or a signed operation at slot s - 1. With NoConflict that
 *    parent is THE signed operation at slot s - 1;
 *  - SignedPrefixClosed: the signed slots are 1..m for some m (no gap);
 *  - IfSpec of WitnessFenceR3 under ChainSpec (the ghost changes nothing it reads).
 * The operation's digest does not depend on its parent (WitnessFence.tla, Request), so "chain"
 * here is about who requested what from which recorded state. That the next operation is the
 * core's honest step from the parent's state is the signer's obligation (R1-S.1, R1-S.0).
 *)
EXTENDS WitnessFenceR3

VARIABLE parent

chainVars == <<vars, parent>>

ChainInit == Init /\ parent = {}

NewPending(c) == pending'[c] \in OpVals /\ pending'[c] # pending[c]

ChainNext ==
  /\ Next
  /\ parent' = parent \cup { <<pending'[c], last'[c]>> : c \in {d \in Copies : NewPending(d)} }

ChainSpec == ChainInit /\ [][ChainNext]_chainVars

ParentTypeOK == parent \subseteq (OpVals \X (Vals \cup {Empty}))

SignedChain ==
  \A v \in signed :
     /\ \E b \in Vals \cup {Empty} : <<v, b>> \in parent
     /\ \A b \in Vals \cup {Empty} :
          <<v, b>> \in parent => \/ (v.s = 1 /\ b = Reg)
                                 \/ (v.s > 1 /\ b \in signed /\ b.s = v.s - 1)

SignedPrefixClosed == \A v \in signed : v.s > 1 => \E u \in signed : u.s = v.s - 1

\* Reachability probe, not a property: "violated" means a behaviour signs at slot 2 and the trace
\* is a witness, so SignedChain and IfSpec's order clause are exercised past slot 1.
ProbeNoSecondSlot == \A v \in signed : v.s < 2

=============================================================================
