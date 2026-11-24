------------------------- MODULE WovenP2_UnaskProbes -------------------------
(*
 * Reachability probes for WovenP2_Unask: can a withdrawal release a lock?
 *
 * Each probe is written as an invariant that says "this never happens". TLC
 * reporting it VIOLATED means the behaviour is reachable, and the trace is a
 * witness; TLC completing with no error means it is unreachable in that model.
 *
 * "Release" here: an honest validator precommitted the question in round 0 (so
 * it is locked on it), and later the withdrawal is decided on a quorum of honest
 * Mu precommits.
 *
 * The probes separate two cases by who certifies that round 0 failed:
 *   honest-only  the Nil precommits of honest validators alone form the certificate;
 *   any          Byzantine validators may complete it (WovenP2_Unask counts every
 *                Byzantine validator as a Nil precommitter in every round).
 *
 * First written during review of the model.
 *)
EXTENDS WovenP2_Unask

HonestNil(axis, r) == Cardinality(NilPrecommitters(r) \cap axis)
HonestOnlyCertEither(r) == HonestNil(Warp, r) >= qw \/ HonestNil(Weft, r) >= qe
HonestOnlyCertBoth(r)   == HonestNil(Warp, r) >= qw /\ HonestNil(Weft, r) >= qe
HonestMuPrecommitters(r) == { m.s : m \in { x \in precommits : x.r = r /\ x.v = Mu } }

ReleaseHappened ==
    /\ \E m \in precommits : m.v \in Question /\ m.r = 0
    /\ \E n \in Honest : decided[n] = Mu
    /\ \E r \in Rounds : Quorum(HonestMuPrecommitters(r))

NoRelease                 == ~ReleaseHappened
NoReleaseHonestCertEither == ~(ReleaseHappened /\ HonestOnlyCertEither(0))
NoReleaseHonestCertBoth   == ~(ReleaseHappened /\ HonestOnlyCertBoth(0))

\* A validator that precommitted the withdrawal prevotes the question in a later round.
MuLockedThenQuestion ==
    \E m \in precommits, p \in prevotes :
        m.v = Mu /\ p.s = m.s /\ p.v \in Question /\ p.r > m.r
NoMuThenQuestion == ~MuLockedThenQuestion
=============================================================================
