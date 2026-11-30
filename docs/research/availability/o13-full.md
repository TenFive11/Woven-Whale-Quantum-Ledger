# O13-F: the full correlated availability CTMC

Status: research model, implemented 2026-11-30. Code: `verification/availability_full/`.
Tests: `verification/test_availability_full.py` and
`verification/test_availability_full_scenarios.py`. Results:
`docs/research/availability/o13-full-results.json`. Run log:
`docs/research/availability/o13-full-run.out`. Production is NO-GO.

**Labels.** Every number below is **modeled at illustrative rates, not measured**. The rates are
parameters chosen to illustrate the model. No failure, repair, storage-fault, recovery,
silent-loss or common-cause rate has been measured for any deployment. "Exact" means computed in
rational arithmetic on the model. It does not mean a measured value. Labels for claims follow
`woven-maths-current.md` (Proved, Model-checked, Measured, Argued, Open).

Two warnings apply to every table:

- **Structural availability is not consensus liveness.** `Live` is necessary for progress, not
  sufficient. The protocol's own `Live` property has a counterexample in a bounded window (maths
  §10, row O2.L1).
- **`P(N_U >= 2)` is a stationary occupancy, not a fork probability.** It is the long-run
  fraction of time during which two or more witnesses have silently lost acknowledged state. It
  is not the probability that anything conflicting was signed or committed.

Also:

- Crash rates are not compromise rates. Custody compromise belongs to a separate adversarial
  model.
- Three Healthy witnesses are not three witnesses backing one authenticated target. Exact-target
  waits (maths §5.5) are outside this model.

## 1. Model

The model is fixed by the owner's ruling: `.claude/state.json`, decision "Phase 3 binding
decisions", item (5).

**Components.**

- 4 Warp validators `w1..w4` and 4 Weft validators `e1..e4`, each in state `H` or `D`.
- 4 shared witnesses `f1..f4`, each in state `H`, `D` or `Q` (baseline), or in `H`, `D`, `Q` or
  `U` (extended).

**State spaces.**

- Baseline: `|Omega| = 2^8 * 3^4 = 20,736` states.
- Extended: `2^8 * 4^4 = 65,536` states.

**Geometry.** This is the scout's and critic's V1 and V2: `f = floor((4 - 1)/3) = 1` per axis, so
`q_W = q_E = 3`. There is one witness set shared by every validator, with threshold 3.

```
Live(x)  iff  #{Warp up} >= 3  and  #{Weft up} >= 3  and  N_H >= 3
```

`D`, `Q` and `U` witnesses do not count toward `N_H`. `U` counts only in the apparent measures.

**Independent transitions.** Rates are per component and per hour; each can be set per component.

| Component | Transition | Rate | Meaning |
|---|---|---|---|
| validator `i` | `H -> D`, `D -> H` | `lam_v[i]`, `mu_v[i]` | crash, restart |
| witness `j` | `H -> D`, `D -> H` | `lam_f[j]`, `mu_f[j]` | ordinary outage, restart with state intact |
| witness `j` | `H -> Q` | `kappa[j]` | observed storage fault |
| witness `j` | `D -> Q` | `kappa_D[j]` | observed fault found at restart (default 0) |
| witness `j` | `Q -> H` | `nu[j] * min(k, c) / k` | authorized recovery; `k = #Q`, `c` = recovery capacity (`None` = parallel) |
| witness `j` (extended) | `H -> U`, `D -> U` | `eta[j]`, `eta_D[j]` | silent loss of acknowledged state |
| witness `j` (extended) | `U -> Q` | `delta[j]` | silent loss detected |

There is no `U -> H` and no `U -> D`. A forgetful witness is never repaired directly to `H`, and
cannot be laundered through a restart.

**Shared failure-domain events.** Each event is one transition at its own rate. Coinciding
targets add, so overlapping domains add rates. An event may span both axes and the witnesses.

| Kind | Owner's examples | Validators | Witness `H` | Witness `D` | `Q` | `U` |
|---|---|---|---|---|---|---|
| `outage` | partition, host, qualified power | `-> D` | `-> D` | stays | **stays** | stays |
| `uncertain` | power with uncertain durability, shared storage uncertainty | `-> D` | `-> Q` | `-> Q` | stays | stays |
| `silent` (extended) | **beyond the ruling's table:** an unqualified shared domain that loses state silently | `-> D` | `-> U` | `-> U` | stays | stays |

- An ordinary outage never clears `Q`.
- Two kinds of event leave a `U` witness unchanged: outages and uncertain-durability events. This
  is the conservative choice for silent-loss exposure. The ruling does not say what such an event
  does to `U`. The other reading (`U -> Q` under an uncertain event) is a one-line change in
  `model.Chain._event_witness_map`.
- The `silent` kind appears only in one labelled row (§5). It exists because O16 is about
  correlated silent loss, which the ruling's independent `eta` cannot express. The owner may drop
  it.
- Custody compromise is not modelled.

**Encoding and generator.**

- State index: `x = v + 256 w`. `v` is the bitmask of Down validators (bits 0-3 Warp, 4-7 Weft).
  `w = sum_j s_j S^j`, with `S = 3` or `4`.
- `model.Chain.rows()` returns one sparse dict per state, diagonal included. Every entry is summed
  exactly in `Fraction` and then converted, so float rows hold correctly rounded rates.
- Baseline size: 276,480 off-diagonal entries with the independent rates (13.3 per row).
- `check_generator` checks two things:
  - `Q_ij >= 0` off the diagonal;
  - every row sums to 0, exactly for `Fraction` rows.
- `check_rules` checks the ruling transition by transition:
  - a repair changes exactly one component;
  - `Q` leaves only to `H`;
  - `U` leaves only to `Q`, and alone;
  - only the listed per-witness moves occur.

**Irreducibility (Argued; checked at run time).** Every repair rate is positive. Every reachable
state then returns to all-healthy, so `pi` is unique on the reachable set. The solver explores the
set reachable from all-healthy, then checks that every state in it reaches all-healthy again. It
refuses the chain otherwise.

**Projections are Markov (Argued; checked exactly).**

- Witness moves never depend on validators.
- An event's effect on the witnesses depends only on the witness state (likewise for
  validators).
- So the witness projection (`S^4` states) and the validator projection (256 states) are strong
  lumpings.
- `test_projections_are_exact_lumpings` checks Dynkin's condition exactly on the full generator,
  for a correlated parameter set with every event type, overlapping domains and capacity 2, on
  both chains.

## 2. Solvers and diagnostics

### Gauss-Seidel (`solve.gauss_seidel`)

- It works on a sparse incoming form, in damage order, normalised every sweep.
- Stopping rule: `||pi Q||_inf <= tol * q_max`, tested every 5 sweeps. It raises `ResidualError`
  at the sweep cap.
- Reported diagnostics:
  - residual `||pi Q||_1` and `||pi Q||_inf`;
  - sweeps;
  - normalisation error `|sum pi - 1|`;
  - minimum and maximum `pi`;
  - states, off-diagonal entries, `q_max`, `omega`, time.

**Default tolerance `1e-17 * q_max`.** On the stiff independent case (`1/nu = 720 h`) the critic
measured:

| Tolerance | `\|dA\|` | Note |
|---|---|---|
| `1e-14` (the A1 rule) | 1.67e-12 | |
| `1e-16` (scout's proposal) | 1.9e-14 | |
| `1e-17` | 1.6e-15 | 260 sweeps |

The suite reproduces this:

- `test_gauss_seidel_stiff_720h` requires `|dA| < 1e-14` at the default.
- `test_a1_rule_is_too_loose_on_the_stiff_case` requires `|dA| > 1e-13` under the A1 rule. This
  is a negative control on the acceptance rule itself.

**Over-relaxation.** `omega = 1.4` (SOR) is used only on the extended rows. Scratch measurements
with this package:

| Chain | `omega = 1` | `omega = 1.4` | Error |
|---|---|---|---|
| extended, detection 720 h | 285 sweeps | 110 sweeps | `\|dA\| <= 4.4e-16` |
| baseline, 720 h | 260 sweeps | 100 sweeps | `\|dA\| <= 2.2e-16` |
| baseline, non-stiff rows | 30 sweeps | 60 sweeps | |
| baseline, facility-wide event | converges | **diverged** | |

So the baseline rows use plain Gauss-Seidel. An extended row whose SOR solve fails falls back to
plain Gauss-Seidel (`omega_fallback`). No row needed the fallback. `test_sor_on_the_stiff_case`
checks SOR against the closed form.

### Exact and near-exact paths

1. **Closed form, independent case.** The per-witness law comes from the balance equations
   (`measures.witness_law_closed`). With `kappa_D = 0` on the baseline it reduces to the owner's
   `pi_H = 1/(1 + lambda/mu + kappa/nu)`. In the extended chain, with `kappa_D = eta_D = 0`, it is
   `pi_H = 1/(1 + lambda/mu + (kappa + eta)/nu + eta/delta)`. A second route
   (`witness_state_law`) solves each witness's own 3- or 4-state chain by exact GTH.
2. **Exact residual certificate (`solve.exact_residual`).** It computes `||pi Q||_1` over the
   integers: `pi` is scaled by the lcm of its denominators, the rates by the lcm of theirs.
   - It is 0 for the exact product form on all 20,736 and all 65,536 states (0.6 s and about 2 s).
   - It is positive when `10^-30` of mass is moved between two states (the certificate is not
     vacuous).
3. **Exact projections (`measures.witness_marginal`, `validator_marginal`).**
   - Components that share no event (and parallel recovery) are independent. They are split into
     groups, each a lumping checked exactly.
   - Within a group, the orbits of the parameter-symmetry group are lumped (checked exactly) and
     solved by exact GTH. The result is lifted uniformly within orbits and **certified** by the
     exact residual.
   - The symmetry argument is not trusted: only the certificate is.
   - Without symmetry, plain Fraction GTH on a coupled 256-state projection took 43 s
     (witnesses) and 101 s (validators). With it, both take under a second.
   - If the orbit chain had more than 120 blocks, the code would fall back to float GTH and label
     the result "near-exact". No scenario does.
4. **Exact joint, uncoupled rows.** If no event touches both validators and witnesses, then
   `pi = pi_V (x) pi_W` from the exact projections. This is certified by the exact residual on the
   full chain, so `A_system = A_validators * A_F` exactly.
   `test_coupling_event_breaks_the_product` is the negative control: a site event makes the
   residual positive.
5. **Lumped joint, symmetric coupled rows.** Float GTH on the counts lumping
   `(#Warp down, #Weft down, #H, #D, #Q, #U)`, after a lumpability check with relative tolerance
   `1e-12`.
6. **Exact first passage (`solve.mean_first_passage`).** A sparse Fraction elimination on the
   transient set. Symmetric starts are solved on the orbit lumping. `test_lumped_restore_time_equals_unlumped`
   checks that this equals the unlumped solve exactly.

## 3. Outputs

| Output | Definition | Method |
|---|---|---|
| `A_system` | `P(Live)` | Gauss-Seidel; exact or lumped where §2 allows |
| `A_W`, `A_E` | `P(>= 3 Warp up)`, `P(>= 3 Weft up)` | exact (validator projection) |
| `A_F = A_honest` | `P(N_H >= 3)` | exact (witness projection) |
| `A_apparent` | `P(N_H + N_U >= 3)` | exact |
| `A_system_apparent` | validators live and `N_H + N_U >= 3` | Gauss-Seidel; exact when uncoupled |
| `P(N_U >= 2)` | stationary occupancy | exact |
| `T_restore` | stationary mean time to restore a 3-of-4 witness quorum: `P(N_H < 3) / flux(N_H < 3 -> N_H >= 3)` | exact |
| `T_4Q` | expected time from all four witnesses in `Q` to `N_H >= 3`, all failures and events active | exact |
| owner's formula | `E[T] = sum_{j=2}^{k} 1/(min(j, c) nu)`: k quarantined, no new failures, others healthy | exact |

In the extended chain, `A_system` uses the honest count `N_H`.

## 4. Validation

Runs: `nice -n 19 python3 -I`, from a temp dir, never `-O`. Python 3.13.18, 4 cores. The
committed log `o13-full-run.out` records the commit, the status and the times.

**`test_availability_full.py`: 45 tests, OK, about 65 s.**

- *State space.*
  - 20,736 and 65,536 states.
  - Reachable sets: 4,096 when `kappa = 0`.
  - 225 live states; encoding round trip; parameter validation (`U` outside the extended chain,
    `delta = 0` with `eta > 0`, negative rates, capacity 0, an unknown event kind).
- *Generator.*
  - Invariants exact on both chains, for a correlated parameter set with every event type,
    overlapping domains, `kappa_D > 0` and capacity 2.
  - Float rows equal the rounded exact rows.
  - **An independent state-by-state reference generator, written from the ruling, equals the
    package's generator** on all baseline states and every third extended state.
  - `check_rules` passes.
  - Hand entries:
    - coinciding site-1 power and host-1 events add;
    - the exit rate of all-healthy equals its hand sum;
    - storage uncertainty sends `D` to `Q`;
    - an outage leaves `Q` unchanged;
    - `kappa_D`, `eta`, `eta_D` and `delta` entries are right, with no `U -> H` and no
      `U -> D`.
- *Closed form.*
  - The owner's `pi_H` holds exactly.
  - The product form is certified exactly, so `A_system = A_W A_E A_F` with no tolerance at all.
  - Heterogeneous validators and witnesses: certified.
  - Gauss-Seidel at 24 h: within `1e-15` (the critic measured 1.1e-16; this run measured
    `|dA| <= 2.2e-16`).
  - Stiff 720 h: within `1e-14`.
  - The A1-rule negative control.
  - SOR.
  - `ResidualError` on too few sweeps.
  - Extended closed form, and the general 4-state balance with `kappa_D` and `eta_D`; both
    certified on 65,536 states.
- *Limiting cases.*
  - Zero-rate events give the same generator as no events.
  - No events gives the independent case (exact projections equal the product of the
    per-witness laws).
  - `eta = eta_D = 0`, with `kappa_D = 0` and with `kappa_D > 0`:
    - the reachable extended states are exactly the 20,736 baseline states;
    - their rows equal the baseline rows state for state;
    - the projected witness law is equal exactly;
    - `P(N_U >= 2) = 0`.
  - Witness-only events with capacity 2 give a product certified exactly; a coupling event
    breaks it.
- *Reductions to existing code* (imported read-only, not edited):
  - The witness law equals `availability_ctmc.solve_fence_full_exact`, exactly, with a shared
    storage shock that hits `U` and `D` there.
  - With `kappa = 0` and site power outages at 1e-4/h, `A_system` equals A1's numeric value
    within `1e-14`, and rounds to the maths value 0.997872548667.
- *Recovery capacity.*
  - The owner's example from the formula: **36.0 h (`c = 2`), 72.0 h (serial), 26.0 h
    (parallel)**, as exact rationals.
  - The same three numbers as first-passage times of the chain itself, two ways:
    - on the full generator, with validators frozen;
    - on the exact witness projection, with validators live.
  - The formula equals the chain for every `k` in 0..4 and every `c` in {1, 2, 3, 4, None}.
  - The per-witness rate is `min(k, c) nu / k` in every state.
  - `A_F` increases strictly with `c`.
- *Negative controls.* Each planted error is caught, and the same checks pass on the correct
  chain:
  - `wrong_rate` (`Q -> H` at `mu_f`): caught by the closed form and the reference generator.
  - `drop_shared_term` (coinciding event terms overwrite): caught by the exit rate and the
    reference generator.
  - `outage_clears_q` (`Q -> D` under an outage): caught by the rules and the reference
    generator.
  - `u_to_h`: caught by the rules, the reference generator and the closed form.
- *Labels*, and a 300 s runtime budget.

**`test_availability_full_scenarios.py`: 13 tests, OK, about 152 s.**

- Every row:
  - converges with diagnostics (`min pi > 0`, normalisation error `< 1e-14`, no SOR fallback);
  - has exact projections that agree with Gauss-Seidel within `1e-13` (observed at most
    2.6e-15);
  - is checked jointly as stated in §5.
- Modeled orderings: correlated rows are worse than independent; uncertain durability is worse
  than a qualified outage; `c = 1 < c = 2 < parallel`; the weak axis has the lower axis
  availability.
- Restore times; silent-loss rows; labels; the CLI (`--json`, unknown ids refused); a 300 s
  budget.

**Runtime budget, and how it is kept.**

- Exact work runs on projections of at most 256 states, with symmetry orbits, or as integer
  residuals. There is no Fraction elimination on the full chain.
- Each chain is built and solved once per process (module caches).
- The extended chain is never solved by Gauss-Seidel in the first file: its independent case is
  certified exactly instead.
- Every solve has a sweep cap.
- Each file fails its own test above 300 s.

## 5. Scenarios

All rows below are modeled at illustrative rates, not measured.

**Base rates (per hour), as maths §6.5 and §6.6.**

- Validators, and witness crashes: MTTF 990 h, MTTR 10 h (`u = 0.99`).
- `kappa = 1/8760`.
- `nu = 1/24` (24 h recovery), parallel unless `c` is given.
- `kappa_D = 0`.
- Extended chain: `eta = 1/87600` (once per 10 years per witness); `delta = 1/720` (30 days)
  unless stated.

Event rates are per domain.

**Columns.**

- `T_restore`, `T_4Q`: in hours.
- Joint check (§2): **E** = exact, certified; **L** = lumped GTH; **–** = none.
- `|dA_sys|`: Gauss-Seidel against that check.

| Group | Row | A_system | A_W | A_E | A_F = A_honest | A_apparent | P(N_U >= 2) | down h/yr | T_restore | T_4Q | joint | \|dA_sys\| |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| independent | recovery 24 h | 0.997869255883 | 0.999407970000 | 0.999407970000 | 0.999051843041 | = A_F | 0 | 18.67 | 5.76 | 26.12 | E | 1.1e-16 |
| independent | recovery 72 h | 0.996922833614 | 0.999407970000 | 0.999407970000 | 0.998104299155 | = A_F | 0 | 26.96 | 8.25 | 78.40 | E | 1.1e-16 |
| correlated power | qualified outage per site `(w_i, e_i, f_i)`, 1e-4 | 0.997488697568 | 0.999287296059 | 0.999287296059 | 0.998902022736 | = A_F | 0 | 22.00 | 5.71 | 26.13 | – | – |
| correlated power | uncertain durability per site, 1e-4 | 0.997264153119 | 0.999287296059 | 0.999287296059 | 0.998672365025 | = A_F | 0 | 23.97 | 6.29 | 26.14 | – | – |
| correlated power | facility outage, all 12, 1e-5 | 0.997700894465 | 0.999297910124 | 0.999297910124 | 0.998941299981 | = A_F | 0 | 20.14 | 6.05 | 26.12 | L | 1.1e-16 |
| correlated storage | shared, all 4 witnesses, 1e-5 | 0.997603020906 | 0.999407970000 | 0.999407970000 | 0.998785292546 | = A_F | 0 | 21.00 | 6.93 | 26.12 | E | 0 |
| correlated storage | shared, all 4 witnesses, 1e-4 | 0.995211366141 | 0.999407970000 | 0.999407970000 | 0.996390803401 | = A_F | 0 | 41.95 | 13.31 | 26.14 | E | 0 |
| correlated storage | split 2 + 2, 1e-4 per class | 0.995320154378 | 0.999407970000 | 0.999407970000 | 0.996499720564 | = A_F | 0 | 41.00 | 9.26 | 26.14 | E | 1.1e-16 |
| asymmetric axes | Weft MTTF 190 h (`u = 0.95`) | 0.984463208005 | 0.999407970000 | 0.985981250000 | 0.999051843041 | = A_F | 0 | 136.10 | 5.76 | 26.12 | E | 0 |
| asymmetric axes | Weft-axis partition, 1e-4 | 0.996771107425 | 0.999407970000 | 0.998308128198 | 0.999051843041 | = A_F | 0 | 28.29 | 5.76 | 26.12 | E | 1.1e-16 |
| asymmetric axes | Weft MTTF 190 h + partition + site power | 0.982593916516 | 0.999287296059 | 0.984352852401 | 0.998902022736 | = A_F | 0 | 152.48 | 5.71 | 26.13 | – | – |
| silent-loss exposure | detection 720 h | 0.996273728015 | 0.999407970000 | 0.999407970000 | 0.997454424293 | 0.999027544941 | 3.84e-4 | 32.64 | 9.53 | 26.13 | E | 2.2e-16 |
| silent-loss exposure | detection 168 h | 0.997527663163 | 0.999407970000 | 0.999407970000 | 0.998709845496 | 0.999015538802 | 2.14e-5 | 21.66 | 6.68 | 26.13 | E | 2.2e-16 |
| silent-loss exposure | 720 h + shared storage 1e-4 | 0.993573496433 | 0.999407970000 | 0.999407970000 | 0.994750992634 | 0.996384989795 | 3.83e-4 | 56.30 | 14.08 | 26.15 | E | 1.1e-16 |
| silent-loss exposure | **beyond the ruling:** silent shared domain, all 4, 1e-5 | 0.987977625244 | 0.999407970000 | 0.999407970000 | 0.989148489709 | 0.998998724443 | 8.22e-3 | 105.32 | 36.71 | 26.18 | E | 1.1e-16 |
| constrained recovery | storage 1e-4, parallel (`c = 4`) | 0.995211366141 | 0.999407970000 | 0.999407970000 | 0.996390803401 | = A_F | 0 | 41.95 | 13.31 | 26.14 | E | 0 |
| constrained recovery | storage 1e-4, `c = 2` | 0.994215059719 | 0.999407970000 | 0.999407970000 | 0.995393316244 | = A_F | 0 | 50.68 | 17.01 | 36.19 | E | 0 |
| constrained recovery | storage 1e-4, serial (`c = 1`) | 0.990579367659 | 0.999407970000 | 0.999407970000 | 0.991753315480 | = A_F | 0 | 82.53 | 30.56 | 72.49 | E | 1.1e-16 |
| constrained recovery | storage 1e-4, serial, 72 h | 0.974804118106 | 0.999407970000 | 0.999407970000 | 0.975959370484 | = A_F | 0 | 220.72 | 70.09 | 219.51 | E | 1.1e-16 |

**Further data in the JSON.** Every row also records:

- `A_system_apparent`;
- `P(N_H = k)`;
- witness-quorum losses per year;
- the owner's formula time;
- the full diagnostics;
- exact values as `n/d` strings.

**Agreement with existing numbers.**

- Independent `A_F` at 24 h (0.999051843041) and at 72 h (0.998104299155) equal maths §6.6.
- Shared storage at 1e-4 gives `A_F` 0.996390803401. Maths §6.6 gives 0.996407691017. The
  difference is expected: the ruling's storage-uncertainty event also sends `D` witnesses to
  `Q`, while the §6.6 default hits Up members only. With `D` hit there too, the existing fence
  chain agrees exactly (`test_existing_fence_chain_agrees`).

**What the rows show.** All of this is modeled at illustrative rates.

- *Constrained recovery is a large lever under shared storage uncertainty.*
  - Going from parallel to serial recovery takes down time from 41.9 to 82.5 h/yr. It roughly
    doubles the time to restore a lost quorum, from 13.3 to 30.6 h.
  - Serial recovery at 72 h reaches 220.7 h/yr.
- *Uncertain-durability power is worse than qualified power*, at the same site rate: 23.97
  against 22.00 h/yr. Each such event quarantines witnesses, so recovery takes `1/nu` instead of
  a restart.
- *Silent loss.*
  - With detection at 720 h, the honest witness availability falls to 0.997454 while the
    apparent one stays at 0.999028. The gap is time in which a witness answers but has forgotten
    state.
  - `P(N_U >= 2)` is 3.8e-4 with independent silent loss, against 2.1e-5 when detection takes
    168 h.
  - A shared silent domain at 1e-5/h raises `P(N_U >= 2)` to 8.2e-3, a factor of 21. This is the
    O16 point in the joint model. That row uses the beyond-ruling `silent` kind.
- *An asymmetric axis dominates:* one weak axis at `u = 0.95` moves down time from 18.7 to
  136 h/yr.

## 6. Limits (what this model does not show)

- **Not liveness**, **not a fork probability**, **not compromise** (see the top of this
  document).
- **Rates are not measured.** Holding times are exponential, and recovery especially is unlikely
  to be. Steady-state `A` is not insensitive to that here.
- **No independent joint check for the three coupled, asymmetric rows** (site domains). For
  these rows `A_system` rests on:
  - the residual bound (`||pi Q||_inf <= 1e-17 q_max`; observed `||pi Q||_1` between 1.2e-18
    and 1.0e-17);
  - the exact projections, which agree within 1.9e-15;
  - the generator, which equals the independent reference.

  A site lumping (L2, 1,365 blocks, scout §6.3) would give one. It is not implemented.
- **Residual against error.** For the coupled rows, the relation between the residual and the
  error in `A` rests on the stiff-case calibration (independent chain) only.
- **Validators are binary.** A validator that loses its lock state (`CrashToQuarantine` in
  `WovenP2_Core.tla`, critic O-e) is not a separate state.
- **Lost anchors under Assumption A** (critic C2) are not modelled. They would be absorbing, or
  very slow to repair, and would need a transient measure.
- **Imperfect recovery** (`Q -> U` or `Q -> B`) is not modelled.
- **Correlated silent loss** appears only in the beyond-ruling `silent` row.
- **Event effects on `U` are a modelling choice** (§1), not fixed by the ruling.
- **Exact-target availability and Byzantine compromise** need separate models (scout §8.3).
- **Python and CI.**
  - Python 3.12 or later is preferred for `math.sumprod`. There is a fallback, and it is slower.
  - The suites are **not wired into CI**. `.github/workflows/check.yml` is outside this task's
    file list, and wiring them in is an owner decision (scout D6).
  - Files under `verification/availability_full/` are not protected checks: the
    `lib.mjs` regex covers top-level `verification/*.py` only (scout D7).

## 7. Reproduce

From a temp dir:

```
nice -n 19 python3 -I <repo>/verification/test_availability_full.py
nice -n 19 python3 -I <repo>/verification/test_availability_full_scenarios.py
nice -n 19 python3 -I <repo>/verification/availability_full/report.py --json o13-full-results.json
```

The report prints the tables. The JSON carries the label, notes, base rates and Python version,
and, for each row, the measures, exact values, cross-checks and diagnostics.

## 8. Proposed text for the maths-document O13 row (not edited here)

> **O13-F (2026-11-30, owner ruling item 5): the full correlated CTMC, done as a research
> model.** `verification/availability_full/`. Baseline `X = (W1..W4, E1..E4, F1..F4)`, validators
> `{H, D}`, witnesses `{H, D, Q}` (20,736 states); extended witnesses add silent loss `U`
> (65,536 states), with `H -> U`, `D -> U`, `U -> Q` and no `U -> H`. Shared failure-domain
> events are additive and span both axes and the witnesses: an outage never clears `Q`, and
> uncertain durability sends `H` or `D` witnesses to `Q`. Recovery capacity `c`, with
> per-witness rate `min(k, c) nu / k`.
>
> Evidence:
> - Generator invariants exact, and equal to an independent reference generator.
> - The independent closed form `pi_H = 1/(1 + lambda/mu + kappa/nu)` and
>   `A_system = A_W A_E A_F` **certified exactly** (integer residual 0 on all 20,736 and 65,536
>   states).
> - Gauss-Seidel at `||pi Q||_inf <= 1e-17 q_max`. The A1 rule `1e-14` admitted
>   `|dA| = 1.67e-12` on the stiff 720 h case and is kept as a negative control.
> - Witness and validator projections exact (certified) in every scenario. The joint law is
>   exact (certified) in 15 of 19 scenario rows and checked by lumped GTH in 1. Three coupled
>   asymmetric rows have no independent joint check (Open).
> - The owner's recovery example reproduced exactly from the chain: 36.0 h (`c = 2`), 72.0 h
>   serial, 26.0 h parallel.
> - Four planted generator errors caught. 58 tests.
>
> Illustrative, modeled at illustrative rates, not measured. Shared storage uncertainty at
> 1e-4/h with 24 h recovery gives `A_system` 0.99521 parallel, 0.99422 at `c = 2` and 0.99058
> serial. Silent loss once per 10 years with detection at 720 h gives `A_honest` 0.99745 against
> `A_apparent` 0.99903, and `P(N_U >= 2) = 3.8e-4` (a stationary occupancy, not a fork
> probability).
>
> Structural availability is not consensus liveness.
>
> Remaining:
> - measured rates;
> - non-exponential recovery;
> - a site lumping for an independent joint check of asymmetric site domains;
> - lost anchors under Assumption A (absorbing; a transient measure);
> - imperfect recovery;
> - validator lock-state loss;
> - correlated silent loss beyond the illustrative row;
> - compromise transitions (separate model);
> - CI wiring of the two suites (owner).
