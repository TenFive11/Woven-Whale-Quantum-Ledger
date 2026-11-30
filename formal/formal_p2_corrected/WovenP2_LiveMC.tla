------------------------------ MODULE WovenP2_LiveMC ------------------------------
(* TLC wrapper for WovenP2_Live: the config file format has no tuples, so the  *)
(* rotation is defined here over validator constants that the configs bind to  *)
(* model values of the same names.                                              *)
EXTENDS WovenP2_Live

CONSTANTS w1, w2, w3, w4, e1, e2, e3, e4

Rot4x1 == <<w1, w2, w3, w4, e1>>
Rot1x4 == <<w1, e1, e2, e3, e4>>
Rot4x4 == <<w1, w2, w3, w4, e1, e2, e3, e4>>
================================================================================
