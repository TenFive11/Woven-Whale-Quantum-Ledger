------------------------- MODULE WitnessRecoveryChecks -------------------------
(*
 * Further checks on WitnessRecovery.tla (O5.1), added after the contract review of c19f501. A
 * separate module that only adds definitions, so WitnessRecovery.tla and every log made with it
 * keep their module hash.
 *
 * The silent witness at authorisation. While auth[c] is held, rcptJ[c] holds the witness that
 * answered J (set at authorisation) and any authorised R-holder that has since applied J
 * (DeliverRec counts only members of auth[c].rw). So the witness that was silent when the
 * authorisation was made is Witnesses \ (auth[c].rw \cup rcptJ[c]). A witness that is down cannot
 * change (every write needs it up), so "it is down now and holds X" means it held X, unseen, when
 * the authorisation was made. NeverAuthorisesWithSilentAhead in WitnessRecovery.tla read the
 * current down set instead, and its trace showed a different case (the review's finding).
 *)
EXTENDS WitnessRecovery

SilentAtAuth(c) == Witnesses \ (auth[c].rw \cup rcptJ[c])

\* Reachability (must be violated): an authorisation made while the witness that did not answer is
\* an honest witness, down, holding a state newer than R.
NeverAuthorisesWithSilentHonestAhead ==
  \A c \in Copies : ~(/\ auth[c] # NoAuth
                      /\ \E w \in SilentAtAuth(c) : /\ w \in down /\ w \notin Liars
                                                    /\ Ans(w) \in Vals /\ Ans(w).s > auth[c].r.s)

\* Reachability (must be violated): the same, the silent witness holding a different operation at
\* or beyond J's sequence number (another copy's request), unseen.
NeverAuthorisesWithSilentConflict ==
  \A c \in Copies : ~(/\ auth[c] # NoAuth
                      /\ \E w \in SilentAtAuth(c) : /\ w \in down /\ w \notin Liars
                                                    /\ Ans(w) \in OpVals /\ Ans(w).s >= auth[c].j.s
                                                    /\ Ans(w) # auth[c].j)

\* Safety: every receipt a copy counts toward J is a real acknowledgement of J by that witness, in
\* its current generation (a liar's counts too: it acknowledged).
ReceiptsAreReal ==
  \A c \in Copies : auth[c] # NoAuth =>
    \A w \in rcptJ[c] : <<w, gen[w], auth[c].j>> \in acc

\* Safety: a copy that recovered started from exactly the receipts it counted, all for its J.
RecoveryStartsOnItsReceipts ==
  \A c \in Copies : (recovered[c] \in OpVals /\ started[c] /\ last[c] = recovered[c])
                      => \A w \in startW[c] : \E g \in {0, 1} : <<w, g, recovered[c]>> \in acc

=============================================================================
