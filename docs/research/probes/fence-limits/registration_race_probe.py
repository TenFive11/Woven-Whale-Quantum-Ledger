#!/usr/bin/env python3
"""Probe (contract review of e7810f1): the window between register_key's QUERY and its ADVANCE.

usage: python3 -I registration_race_probe.py <verification dir>

The key is registered on all four witnesses. A second, fresh database for the same key starts
(a second live copy: an operator error) and its QUERY passes. Before its ADVANCE is sent, the
real signer backs seq 2 with wit4 down, a copy is taken at seq 2, the signer backs seq 4, wit4
returns, and wit1 and wit2 lose their databases. The fresh copy's ADVANCE then puts the
registration back on wit1 and wit2 (the state they held before they were wiped), and the copy
at seq 2 starts. Faults needed: two wiped witnesses and a second live copy inside one witness
exchange (1.5 s). It is the restored-backup limit: witnesses back at an older state they once
held look behind. Prints the outcome; exits 0 either way (it records, it does not gate).
"""
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import test_p5_registration as t  # noqa: E402

OUT: dict = {}


class Race(t.LiveWitnesses):
    def test_race(self) -> None:
        s = self.open()
        self.close(s)
        orig = self.client._rpc_all
        armed = {"on": True}

        def hooked(payload, enough=None, only=None):
            if armed["on"] and payload.get("op") == "ADVANCE" and payload.get("seq") == 0:
                armed["on"] = False
                self.stop("wit4")
                s1 = self.open()
                self.nil_round(s1, 0)
                self.close(s1)
                shutil.copy(self.root / "w1.db", self.root / "stale.db")
                s1 = self.open()
                self.nil_round(s1, 1)
                self.close(s1)
                self.start("wit4")
                self.wipe("wit1")
                self.wipe("wit2")
                OUT["before_advance"] = {w: self.held(w)[:2] for w in ("wit1", "wit2", "wit3", "wit4")}
            return orig(payload, enough=enough, only=only)

        self.client._rpc_all = hooked
        f = self.open(db="fresh.db")
        OUT["fresh_copy"] = self.starts(f)
        self.close(f)
        self.client._rpc_all = orig
        OUT["after_advance"] = {w: self.held(w)[:2] for w in ("wit1", "wit2", "wit3", "wit4")}
        st = self.open(db="stale.db")
        OUT["stale_copy_seq2"] = self.starts(st)
        OUT["stale_min_new_signing_round"] = st.min_new_signing_round


if __name__ == "__main__":
    unittest.main(argv=["race"], exit=False, verbosity=0)
    for k, v in OUT.items():
        print(f"{k}: {v}")
    print("RESULT:", "LIMIT SHOWN (stale copy started)" if OUT.get("stale_copy_seq2") == "started" else "limit not shown")
