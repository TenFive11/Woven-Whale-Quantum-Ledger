------------------------------ MODULE WovenP2_L1C1MC ------------------------------
(* TLC wrapper for WovenP2_L1C1S and WovenP2_L1C1D (L1-C1, research only): the   *)
(* config format has no tuples, so the rotation and the honest sweep order are  *)
(* defined here over validator constants bound to model values of the same name. *)
EXTENDS WovenP2_L1C1D

CONSTANTS w1, w2, w3, w4, e1, e2, e3, e4

Rot4x1 == <<w1, w2, w3, w4, e1>>
Ord4x1 == <<w1, w2, w3, e1>>              \* honest when Byzantine = {w4}
Rot4x4 == <<w1, w2, w3, w4, e1, e2, e3, e4>>
Ord4x4 == <<w1, w2, w3, e2, e3, e4>>      \* honest when Byzantine = {w4, e1}
================================================================================
