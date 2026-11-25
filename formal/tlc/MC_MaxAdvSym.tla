--------------------------- MODULE MC_MaxAdvSym ---------------------------
\* MC_MaxAdversary plus symmetry over interchangeable keys and values.
\* Init (all-Byzantine ballots), Next and every checked invariant are
\* invariant under permuting correct keys within an axis, faulty keys within
\* an axis, and Values. Requires Warp/Weft/Values as TLC model values.
EXTENDS MC_MaxAdversary, TLC
Sym ==
  Permutations(CorrectW) \cup Permutations(CorrectE) \cup
  Permutations(FaultyW) \cup Permutations(FaultyE) \cup Permutations(Values)
=============================================================================
