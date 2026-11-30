"""O13-F: the full correlated availability CTMC of Woven Ledger (research model, stdlib only).

Every number this package prints is modeled at illustrative rates, not measured: the rates are
parameters chosen to illustrate the model, and no failure, repair, storage-fault, recovery or
common-cause rate has been measured for any deployment.

Scope (owner's O13 ruling, state.json "Phase 3 binding decisions", item 5):
  baseline  X = (W1..W4, E1..E4, F1..F4); validators in {H, D}; witnesses in {H, D, Q};
            |Omega| = 2^8 * 3^4 = 20,736;
  extended  witnesses also in U (silent loss of acknowledged state): 2^8 * 4^4 = 65,536.
  Live: at least 3 of 4 Warp and 3 of 4 Weft validators up, and at least 3 of the 4 shared
  witnesses Healthy (H). D, Q and U witnesses do not count (U counts only in A_apparent).

What the numbers are NOT.
  - Note that structural availability is not consensus liveness: Live is a necessary condition
    for progress, not a liveness claim (the protocol's own Live property has a bounded-window
    counterexample, maths §10 row O2.L1).
  - P(N_U >= 2) is a stationary occupancy, not a fork probability: it is the long-run fraction of
    time with two or more silently forgetful witnesses, not the probability that anything
    conflicting was signed or committed.
  - Crash rates are not compromise rates; custody compromise belongs to a separate adversarial
    model. Three Healthy witnesses are not three witnesses backing one authenticated target.

Modules: model (state space, events, generator, rule checks), solve (Gauss-Seidel with
diagnostics, GTH, exact residual certificate, lumping, first passage), measures (closed forms,
product form, exact projected marginals, availability measures, quorum restore times),
scenarios (the owner's scenario tables), report (CLI).
"""
from __future__ import annotations

VERSION = "o13-full-1"
LABEL = "modeled at illustrative rates, not measured"
