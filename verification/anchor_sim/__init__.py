"""AdvanceAnchor compare-and-advance simulator (Assumption A track, A-IF).

Specification: docs/research/anchoring/advance-anchor-interface.md. Tests:
verification/test_anchor_sim.py. Results are "Model-checked within bounds (simulator, exhaustive over
the stated schedules)"; nothing here is evidence about a device. Stdlib only. Never run with -O.

    cd "$(mktemp -d)" && nice -n 19 python3 -I <repo>/verification/anchor_sim [--quick]
"""
from .anchor import (APPLIED, COMMITTED, DEVICE_FAULTS, DEVICE_KINDS, IDEMPOTENT, MISMATCH, NOT_SUCCESSOR,
                     OUTCOMES, REJECT_REASONS, REJECTED, UNAVAILABLE, UNCERTAIN, Anchor, Device, anchor_le, decide,
                     device_step, genesis, is_bound, root, successor, valid_successor, well_formed_root)
from .explore import (ALL_CONTROLS, ALL_PROPERTIES, CLIENTS, CONTROLS, CRASH_CUTS, FAULTS, MORE_CONTROLS, PROPERTIES,
                      ROUND2_CONTROLS, SCHEDULES, Config, Result, describe, explore, initial_state)

__all__ = [
    "COMMITTED", "REJECTED", "UNCERTAIN", "UNAVAILABLE", "OUTCOMES", "DEVICE_KINDS", "DEVICE_FAULTS",
    "APPLIED", "IDEMPOTENT", "MISMATCH", "NOT_SUCCESSOR", "REJECT_REASONS",
    "Anchor", "Device", "anchor_le", "decide", "device_step", "genesis", "is_bound", "root", "successor",
    "valid_successor", "well_formed_root",
    "ALL_CONTROLS", "ALL_PROPERTIES", "CLIENTS", "CONTROLS", "CRASH_CUTS", "FAULTS", "MORE_CONTROLS", "PROPERTIES",
    "ROUND2_CONTROLS",
    "SCHEDULES", "Config", "Result", "describe", "explore", "initial_state",
]
