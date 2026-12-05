# M3-01: cryptographic inventory of `main` (committed record)

This directory commits the phase 3 cryptographic inventory and its independent check, which until
2026-12-05 existed only as working files (the final contract review found M3-01 not met for that
reason). The texts are byte-for-byte copies of the working files, unedited:

| File | What it is | sha256 (first 16) |
|---|---|---|
| `inventory.md` | The M3-01 scout report: every signing and verification call site, backend, message type, cache and bypass path on `main` at `5a5e89c` | `d7215283b625e193` |
| `critic.md` | The independent critic's report on it, verdict "corrected" | `002015f3eb76432b` |
| `probes/scout/`, `probes/critic/` | The probe scripts and their outputs that the two reports' **Measured** items rest on | — |

How to read them:

- **The critic's corrections take precedence** over the scout report wherever they disagree; the
  critic lists them at the top of `critic.md`.
- Both reports describe `main` at `5a5e89c`, **before** the M3-07 strict boundary existed. For the
  current boundary, its mandatory use and its no-bypass test, see `../boundary-correspondence.md`,
  `../strict-policy.md` and `docs/research/probes/m3-boundary/`.
- The reports cite their probes and outputs at the working paths where they ran (under a
  session scratch directory and `.superpowers/`, neither of which is in the repository). The same
  files are committed here under `probes/`, unchanged; run them as the reports describe, with
  `python3 -I` from a temporary directory, never with `-O`.
- Labels are the reports' own: Measured (run in that session, with the output named), Argued (by
  reading), Open. Nothing here is Proved or Model-checked.
