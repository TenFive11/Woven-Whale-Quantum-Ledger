# Regression on changes 33 and 34 (2026-11-25)

Full P5 regression on commit `5285850` (`verification/` unchanged since). Same commands as
`../regression-change32/README.md`. All exit 0 (`status.txt`):
- 138 liveness checks and 14 P0 controls;
- the limits probe;
- 15 scenarios;
- the stop at commit;
- campaigns C1 to C4, with C1 p50 350 ms;
- the crash matrix with registration: 826 cases, 0 anomalies, 0 waits.
