------------------------------ MODULE WovenP2_L1C1SMC ------------------------------
(* TLC wrapper for running S (WovenP2_L1C1S) on its own, without D's variables. *)
(* Same rotation and sweep order as WovenP2_L1C1MC.                            *)
EXTENDS WovenP2_L1C1S

CONSTANTS w1, w2, w3, w4, e1, e2, e3, e4

Rot4x1 == <<w1, w2, w3, w4, e1>>
Ord4x1 == <<w1, w2, w3, e1>>              \* honest when Byzantine = {w4}
Rot4x4 == <<w1, w2, w3, w4, e1, e2, e3, e4>>
Ord4x4 == <<w1, w2, w3, e2, e3, e4>>      \* honest when Byzantine = {w4, e1}
================================================================================
