#!/usr/bin/env python3
"""Checks of two mathematical statements in the 'Dark flow' upload of 2026-11-25
("Holographic Micro-Token Networks", sections 3.1 and 8), written from its definitions as
quoted by the reader extraction; none of the upload's code is run here.

1. Section 3.1: under a uniform multinomial allocation of N nodes to S subnets at positions
   p_i, the upload says E||D||^2 "scales as O(N/S) times a geometry factor". Exact
   enumeration (small N, S) and the closed form give E||D||^2 = N * G, where
   G = (1/S) sum ||p_i - p_bar||^2 is the upload's own geometry term: linear in N with no 1/S.
2. Section 8: "each migration contributes at most p_max to ||D||". One migration src -> dst
   changes D by p_dst - p_src; on a ring of S subnets (the upload's make_topology layout) its
   norm reaches 2 * p_max for antipodal subnets.
Stdlib only.  usage: python3 -I darkflow_checks.py
"""
import itertools
import math


def ring(S):
    return [(math.cos(2 * math.pi * i / S), math.sin(2 * math.pi * i / S)) for i in range(S)]


def geometry(P):
    S = len(P)
    cx, cy = sum(p[0] for p in P) / S, sum(p[1] for p in P) / S
    return sum((p[0] - cx) ** 2 + (p[1] - cy) ** 2 for p in P) / S


def exact_ed2(N, P):
    """E||D||^2 by enumerating every assignment of N labelled nodes to S subnets."""
    S = len(P)
    nbar = N / S
    total = 0.0
    for assign in itertools.product(range(S), repeat=N):
        n = [assign.count(i) for i in range(S)]
        dx = sum((n[i] - nbar) * P[i][0] for i in range(S))
        dy = sum((n[i] - nbar) * P[i][1] for i in range(S))
        total += dx * dx + dy * dy
    return total / S ** N


print("1. E||D||^2 against N*G (uniform multinomial, subnets on a unit ring)")
for N, S in ((3, 3), (4, 3), (5, 4), (6, 4), (6, 5)):
    P = ring(S)
    e, G = exact_ed2(N, P), geometry(P)
    print(f"   N={N} S={S}: exact {e:.6f}   N*G {N * G:.6f}   (N/S)*G {N / S * G:.6f}   equal to N*G: {abs(e - N * G) < 1e-9}")
print("2. Largest change of ||D|| from one migration (unit ring, p_max = 1)")
for S in (4, 6, 8, 7):
    P = ring(S)
    worst = max(math.dist(P[a], P[b]) for a in range(S) for b in range(S))
    print(f"   S={S}: max ||p_dst - p_src|| = {worst:.6f}  (> p_max = 1: {worst > 1 + 1e-9})")
