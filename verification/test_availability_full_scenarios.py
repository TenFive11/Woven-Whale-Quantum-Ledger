#!/usr/bin/env python3
"""Scenario tables of the O13-F availability CTMC, with their cross-checks.

    nice -n 19 python3 -I verification/test_availability_full_scenarios.py   (from a temp dir; never -O)

Every number is modeled at illustrative rates, not measured. The scenarios are the owner's list
(item 5 of the O13 ruling): independent, correlated power, correlated storage uncertainty,
asymmetric axes, silent-loss exposure and constrained recovery.

For every scenario: the generator passes its acceptance checks; Gauss-Seidel converges to its
residual bound; every projected quantity (A_W, A_E, A_F, A_apparent, P(N_U >= 2), the witness
count law) agrees with the EXACT projected solution; where all rates and events are symmetric,
the joint A_system agrees with an independent float GTH on the counts lumping; in the
independent rows it agrees with the closed form.

Runtime budget (target: under three minutes on one core). How: the whole table is solved once
per process (module cache) and every test reads from it; the projections are solved exactly on
at most 256 states with symmetry lumping; the CLI test reruns only two baseline rows.
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from fractions import Fraction
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
import availability_full as pkg  # noqa: E402
from availability_full import report as R  # noqa: E402
from availability_full import scenarios as SC  # noqa: E402

_T0 = time.perf_counter()
_TABLE: List[Dict[str, object]] = []


def table() -> Dict[str, Dict[str, object]]:
    if not _TABLE:
        _TABLE.extend(SC.run_all())
    return {str(r["id"]): r for r in _TABLE}


# Tolerances. GS stops at ||pi Q||_inf <= 1e-17 q_max; the critic measured |dA| <= 1.6e-15 at that
# bound even on the stiff 720 h case. The exact projections are Fraction (no error) and the
# lumped GTH is float without subtraction. 1e-13 leaves a margin of more than fifty.
TOL_PROJECTED = 1e-13
TOL_JOINT = 1e-13


class ScenarioTableTest(unittest.TestCase):
    def test_owner_scenario_groups_present(self) -> None:
        groups = {g for g, _, _, _ in SC.SCENARIOS}
        self.assertEqual(groups, {"independent", "correlated power", "correlated storage", "asymmetric axes",
                                  "silent-loss exposure", "constrained recovery"})
        self.assertEqual(len(SC.SCENARIO_IDS), len(set(SC.SCENARIO_IDS)))

    def test_every_row_converges_with_diagnostics(self) -> None:
        for sid, r in table().items():
            d = r["diagnostics"]
            self.assertTrue(d["converged"], sid)  # type: ignore[index]
            self.assertLessEqual(d["residual_inf"], d["tol"] * d["qmax"], sid)  # type: ignore[index, operator]
            self.assertLess(d["residual_l1"], 1e-16, sid)  # type: ignore[index, operator]
            self.assertEqual(d["clipped_negative"], 0, sid)  # type: ignore[index]
            self.assertLess(d["normalisation_error"], 1e-14, sid)  # type: ignore[index, operator]
            self.assertGreater(d["min_pi"], 0, sid)  # type: ignore[index, operator]
            self.assertFalse(d["omega_fallback"], sid)  # type: ignore[index]
            self.assertEqual(d["omega"], SC.OMEGA_EXTENDED if "extended" in str(r["chain"]) else 1.0, sid)  # type: ignore[index]
            # kappa > 0 in every row, so the whole state space is reachable
            self.assertEqual(d["states"], 65_536 if "extended" in str(r["chain"]) else 20_736, sid)  # type: ignore[index]

    def test_projections_are_exact_and_agree(self) -> None:
        for sid, r in table().items():
            self.assertEqual(r["projection_methods"], {"witness": "exact", "validator": "exact"}, sid)
            cc = r["cross_check"]
            self.assertLess(cc["max_dev_projected_vs_exact"], TOL_PROJECTED, (sid, cc["deviations"]))  # type: ignore[index]

    def test_joint_cross_checks(self) -> None:
        """The joint A_system is checked in every row: exactly (certified product of the exact
        projections) when nothing couples validators and witnesses, by lumped GTH on the counts
        lumping when fully symmetric, and by the code-independent site lumping (site_lump.py)
        for the coupled site-domain rows."""
        site_rows = {"power-site-1e-4", "power-site-uncertain-1e-4", "weft-weak+partition+sites"}
        for sid, r in table().items():
            cc = r["cross_check"]
            method = cc["joint_method"]  # type: ignore[index]
            coupled = SC.coupled(dict((s[1], s[3]) for s in SC.SCENARIOS)[sid]())
            if not coupled:
                self.assertEqual(method, "exact", sid)
                self.assertLess(cc["A_system_dev_exact"], TOL_JOINT, sid)  # type: ignore[index]
                self.assertIn("A_system", r["exact"])  # type: ignore[operator]
            elif sid in site_rows:
                self.assertEqual(method, "site-lumped", sid)
                self.assertLess(cc["A_system_dev_site_lumped"], TOL_JOINT, sid)  # type: ignore[index]
            else:
                self.assertEqual(method, "lumped", sid)
                self.assertLess(cc["A_system_dev_lumped"], TOL_JOINT, sid)  # type: ignore[index]
            if "A_system_dev_closed_form" in cc:  # type: ignore[operator]
                self.assertLess(cc["A_system_dev_closed_form"], 1e-14, sid)  # type: ignore[index]
        self.assertEqual(table()["power-facility-1e-5"]["cross_check"]["joint_method"], "lumped")  # type: ignore[index]

    def test_residual_margin_is_reported(self) -> None:
        """Every row records how much of the residual bound it used (residual_inf / (tol q_max)).
        Reported, not loosened: a row that cannot reach the bound raises ResidualError. On
        2026-11-30 the largest was silent-720h+storage-1e-4 at about 0.87."""
        margins = {}
        for sid, r in table().items():
            d = r["diagnostics"]
            f = d["bound_fraction"]  # type: ignore[index]
            self.assertAlmostEqual(f, d["residual_inf"] / (d["tol"] * d["qmax"]), places=12)  # type: ignore[index, operator]
            self.assertLessEqual(f, 1.0, sid)  # type: ignore[operator]
            margins[sid] = f
        sys.stderr.write("\nresidual_inf / bound per row: " +
                         ", ".join(f"{k} {v:.2f}" for k, v in sorted(margins.items(), key=lambda kv: -kv[1])) + "\n")
        self.assertEqual(len(margins), len(SC.SCENARIOS))

    def test_independent_rows_match_closed_form(self) -> None:
        t = table()
        for sid in ("indep-24h", "indep-72h"):
            self.assertIn("A_system_closed_form", t[sid]["cross_check"])  # type: ignore[operator]

    def test_modeled_orderings(self) -> None:
        """Directions the model must show (all modeled at illustrative rates)."""
        t = table()
        a = {sid: float(r["A_system"]) for sid, r in t.items()}  # type: ignore[arg-type]
        for sid in ("power-site-1e-4", "power-site-uncertain-1e-4", "power-facility-1e-5",
                    "storage-shared-1e-5", "storage-shared-1e-4", "storage-split-1e-4", "weft-partition-1e-4"):
            self.assertLess(a[sid], a["indep-24h"], sid)
        self.assertLess(a["indep-72h"], a["indep-24h"])
        # an uncertain-durability power event quarantines: worse than a qualified outage
        self.assertLess(a["power-site-uncertain-1e-4"], a["power-site-1e-4"])
        self.assertLess(a["storage-shared-1e-4"], a["storage-shared-1e-5"])
        # constrained recovery
        self.assertLess(a["storage-1e-4-c2"], a["storage-1e-4-parallel"])
        self.assertLess(a["storage-1e-4-serial"], a["storage-1e-4-c2"])
        self.assertLess(a["storage-1e-4-serial-72h"], a["storage-1e-4-serial"])
        self.assertEqual(a["storage-1e-4-parallel"], a["storage-shared-1e-4"])
        # asymmetric axes
        weak = t["weft-weak"]
        self.assertLess(weak["A_E"], weak["A_W"])  # type: ignore[operator]
        self.assertEqual(weak["A_W"], t["indep-24h"]["A_W"])

    def test_restore_times(self) -> None:
        t = table()
        q = {sid: t[sid]["witness_quorum"] for sid in t}
        self.assertEqual(q["storage-1e-4-parallel"]["restore_from_4Q_no_failures_hours"], 26.0)  # type: ignore[index]
        self.assertEqual(q["storage-1e-4-c2"]["restore_from_4Q_no_failures_hours"], 36.0)  # type: ignore[index]
        self.assertEqual(q["storage-1e-4-serial"]["restore_from_4Q_no_failures_hours"], 72.0)  # type: ignore[index]
        for sid, w in q.items():
            # failures during recovery can only lengthen the restore from 4Q
            self.assertGreaterEqual(w["restore_from_4Q_hours"], w["restore_from_4Q_no_failures_hours"], sid)  # type: ignore[index]
            self.assertGreater(w["mean_restore_hours"], 0, sid)  # type: ignore[index]
        self.assertLess(q["storage-1e-4-parallel"]["mean_restore_hours"], q["storage-1e-4-serial"]["mean_restore_hours"])  # type: ignore[index]

    def test_silent_loss_rows(self) -> None:
        t = table()
        for sid, r in t.items():
            ext = "extended" in str(r["chain"])
            self.assertEqual(ext, r["group"] == "silent-loss exposure", sid)
            self.assertGreaterEqual(r["A_apparent"], r["A_honest"], sid)  # type: ignore[operator]
            self.assertGreaterEqual(r["A_system_apparent"], r["A_system"], sid)  # type: ignore[operator]
            if ext:
                self.assertGreater(r["P_NU_ge_2"], 0, sid)  # type: ignore[operator]
                self.assertGreater(r["A_apparent"], r["A_honest"], sid)  # type: ignore[operator]
            else:
                self.assertEqual(r["P_NU_ge_2"], 0.0, sid)
                self.assertEqual(r["A_apparent"], r["A_honest"], sid)
        self.assertLess(t["silent-168h"]["P_NU_ge_2"], t["silent-720h"]["P_NU_ge_2"])  # type: ignore[operator]
        self.assertGreater(t["silent-shared-domain-1e-5"]["P_NU_ge_2"], 10 * t["silent-720h"]["P_NU_ge_2"])  # type: ignore[operator]
        self.assertIn("BEYOND THE RULING", SC.SCENARIOS[SC.SCENARIO_IDS.index("silent-shared-domain-1e-5")][2])

    def test_labels_on_every_row(self) -> None:
        for sid, r in table().items():
            self.assertEqual(r["label"], pkg.LABEL, sid)
        self.assertIn("modeled at illustrative rates", pkg.LABEL)


class ReportCliTest(unittest.TestCase):
    def test_cli_json_and_text(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "o13.json"
            rc = R.main(["--quiet", "--ids", "indep-24h,storage-1e-4-c2", "--json", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text())
        self.assertEqual(data["label"], pkg.LABEL)
        self.assertIn("structural availability is not consensus liveness", data["notes"])
        self.assertIn("stationary occupancy, not a fork probability", data["notes"])
        self.assertEqual([r["id"] for r in data["rows"]], ["indep-24h", "storage-1e-4-c2"])
        self.assertEqual(data["rows"][0]["A_system"], table()["indep-24h"]["A_system"])
        text = R.format_table(data["rows"])
        self.assertIn("modeled at illustrative rates", text)

    def test_cli_rejects_unknown_id(self) -> None:
        import contextlib
        import io
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            R.main(["--ids", "no-such-row"])

    def test_exact_values_are_fractions_where_claimed(self) -> None:
        """The JSON records exact projected values as exact fractions too (strings n/d)."""
        r = R.row_record(table()["indep-24h"])
        for key in ("A_W", "A_E", "A_F", "A_apparent", "P_NU_ge_2"):
            self.assertIsInstance(r["exact"][key], str, key)
            self.assertEqual(float(Fraction(r["exact"][key])), r[key], key)
        for key in ("mean_restore_hours", "restore_from_4Q_hours", "restore_from_4Q_no_failures_hours"):
            self.assertIsInstance(r["exact"][key], str, key)
            self.assertEqual(float(Fraction(r["exact"][key])), r["witness_quorum"][key], key)
        self.assertEqual(Fraction(r["exact"]["restore_from_4Q_no_failures_hours"]), 26)
        self.assertEqual(json.loads(json.dumps(r)), r)


class ZzRuntimeBudgetTest(unittest.TestCase):
    def test_runtime_budget(self) -> None:
        """Runs last (classes load in name order). Fails above 300 s so creeping cost is noticed."""
        self.assertLess(time.perf_counter() - _T0, 300.0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
