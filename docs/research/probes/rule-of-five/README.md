# Rule-of-five and unasking models

Models behind `docs/research/rule-of-five-and-unasking.md`. All are stdlib-only Python and deterministic. They are exploratory models, not part of the protocol: their parameters (acceptance rates, failure rates, outage shares) are assumptions stated in each file.

| File | What it computes | Run time | Saved output |
|------|------------------|----------|--------------|
| `rule_of_five_model.py` | The rule as a stopping rule (exact), a cap of K attempts in the weave, the five-attestation gate, and the finish gate's recorded runs when given `.claude/traces.jsonl` | 3 s | `rule_of_five_output.txt` (run with no argument) |
| `unasking_rules_model.py` | The three unasking rules: the weave as a queue (seeded simulation, 12 seeds), abuse of withdrawal (exact), the gate and an asker's breaker (exact) | 90 s | `unasking_rules_output.txt` |
| `exact_checks.py` | 41 exact checks of the stopping rule, bargaining with delay, five as evidence, and k-of-n gates, written independently in review | 40 s | `exact_checks_output.txt` |
| `exact_checks_controls.py` | 7 negative controls showing those checks fail on wrong formulas | 1 s | `exact_checks_controls_output.txt` |
| `breaker_bound.py` | The score of a circuit breaker supplied to the project is bounded by its own trip threshold | 1 s | `breaker_bound_output.txt` |

```sh
python3 -I docs/research/probes/rule-of-five/rule_of_five_model.py                       # compare with rule_of_five_output.txt
python3 -I docs/research/probes/rule-of-five/rule_of_five_model.py .claude/traces.jsonl  # adds the finish gate's recorded runs
python3 -I docs/research/probes/rule-of-five/unasking_rules_model.py
python3 -I docs/research/probes/rule-of-five/exact_checks.py
python3 -I docs/research/probes/rule-of-five/exact_checks_controls.py "$PWD/docs/research/probes/rule-of-five/exact_checks.py"
python3 -I docs/research/probes/rule-of-five/breaker_bound.py
```

Both models were re-implemented independently by review agents. Every number matched; several conclusions drawn from them did not survive, and the write-up keeps those as "Refuted". Read the write-up before relying on any table here.
