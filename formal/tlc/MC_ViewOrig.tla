---------------------------- MODULE MC_ViewOrig ----------------------------
\* Honest-projection view over the ORIGINAL spec (for reduction cross-check).
EXTENDS WovenP2_Corrected
HonestView ==
  <<round, lockedVal, lockedRound, decidedVal,
    {m \in prevotes : m.src \in Correct}, {m \in precommits : m.src \in Correct}>>
=============================================================================
