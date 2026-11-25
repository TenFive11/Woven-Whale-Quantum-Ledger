# P5: adaptive timeouts, correlated-failure availability, bootstrap registration, OpenSSL Ed25519

Date: 2026-11-25. Code: `verification/run_p5_multiheight_testnet.py` changes 29 to 31. Every
number below comes from a command in this note; the raw output is under `probes/`.

## 1. Adaptive base timeout: A/B on the loopback testnet (change 29)

**Question.** Does a base timeout that follows the measured step delays (the "refractive"
timeout of the v5.6 acoustic material, made concrete) commit faster than the fixed 0.30 s base?

**Rule tested.** For every round it takes part in, a node measures three delays: from its propose
step to the proposal being processed, and from its prevote step to the third Warp prevote and the
third Weft prevote for the proposed value. It keeps an exponentially weighted mean and variance
of each (alpha = 1/8) and sets the base to the largest mu + k sigma, with k from Cantelli's
inequality at eps / 3 per channel (k = sqrt(59) = 7.68 for eps = 0.05). It is capped at 5 s and
floored by the signer at 0.05 s, and it stays at 0.30 s until each channel has 4 samples. The
round backoff (base x (1 + 0.5 r)) applies on top. By Cantelli and the union bound, a step whose
delays had exactly the estimated moments would outlast the base with probability at most 0.05.
The estimates come from correlated samples, so this is a design target, not a guarantee.

**Safety.** Timeouts decide liveness only. The signer owns the floor (`set_timeout_base` never
goes below `timeout_floor_s`), so nothing that goes through the signer's API makes it accept a
Nil vote before the floor. The floor itself comes from the node configuration, which could
already set `timeout_s`; the signer and the node share one process here, so this is a boundary
of the API, not of the process. With the option off, the floor is the configured base and
nothing changes it (`verification/test_p5_adaptive_timeout.py`, 13 checks).

**Method.** `python3 -I docs/research/probes/timeout-ab/timeout_ab.py --trials 5 --heights 8 --out <dir>`.
- Each run: 4 witness daemons, 8 validator processes, real mTLS, SQLite signers and Ed25519,
  8 heights. Arms alternate within each trial. The delay draws are seeded per run directory,
  so both arms get the same scenario settings but not the same draws.
- Scenarios:
  - `LAN`: no added delay;
  - `DEAD_PROPOSERS`: w3 and e3 never start;
  - one-way delays injected by the receiver on validator messages only (witness exchanges are not
    delayed): `WAN_UNIFORM_60` (60 ± 20 ms), `WAN_SPLIT_10_90` (10 ms within an axis, 90 ± 30 ms
    across), `WAN_HEAVY_180` (180 ± 60 ms), `SPIKE_20_TO_160` (20 ms, times 8 from 8 s).
- Machine: 4 CPUs, time scale 1, the pure-Python Ed25519 of the time (change 31 came after).
- The per-run statistic is the median per-height commit latency over heights 1 to 7. Arms are
  compared with an exact two-sided Mann–Whitney test over the 5 runs of each arm.

**Results** (60 runs: all finished, **0 conflicting commits**; `probes/timeout-ab/summary.json`,
SHA-256 `dfef74f3…`, with `runs.jsonl` and `ab.log`):

| Scenario | Median latency, fixed (ms) | Median latency, adaptive (ms) | Change | p | Nil votes on timeout (fixed, per run) | Nil votes on timeout (adaptive, per run) | Final base, adaptive (s) |
|---|---|---|---|---|---|---|---|
| LAN | 1024 | 1029 | +0.4 % | 0.84 | 1 0 0 0 0 | 0 1 1 0 0 | 0.74 |
| DEAD_PROPOSERS | 747 | 781 | +4.6 % | 0.31 | 24 24 24 24 23 | 24 23 20 24 20 | 0.57 |
| WAN_UNIFORM_60 | 1142 | 1075 | −5.9 % | 1.00 | 14 0 0 0 18 | 0 1 0 0 0 | 0.83 |
| WAN_SPLIT_10_90 | 1099 | 1114 | +1.4 % | 0.69 | 1 1 0 12 1 | 2 0 0 1 0 | 0.97 |
| WAN_HEAVY_180 | 1333 | 1346 | +1.0 % | 0.84 | 17 16 19 58 21 | 1 5 27 25 22 | 1.04 |
| SPIKE_20_TO_160 | 1107 | 1044 | −5.7 % | 0.31 | 0 1 21 1 0 | 0 0 0 0 0 | 0.74 |

The p90 latency, median over runs, was 1726 ms fixed against 2080 ms adaptive with dead
proposers, and 1506 ms against 1314 ms in the spike.

**Reading.**
1. No latency difference is significant in any scenario. With 5 runs per arm the smallest
   possible p is 0.008, and the smallest observed is 0.3095.
2. Under added delay the adaptive base removes most premature Nil votes: 32 → 1 in total at
   60 ms, and 23 → 0 in the spike. Where the fixed base gave a bad run (58 Nil votes, 4 heights
   needing a later round) the adaptive arm had none that bad.
3. With dead proposers it is worse: the base rises to about 0.57 s, so each dead proposer costs
   more, and the p90 latency is 20 % higher.
4. The base rises above 0.30 s even on LAN. A height takes about 1 s here, and most of that is
   per-message cost (one TLS connection per message to each of 7 peers, three witness round
   trips), not waiting for timeouts. With k = 7.68 the bound is far above the typical delay.

**Decision recorded.** The option stays off by default. On this testnet the timeout is not the
bottleneck, and a lower k (Jacobson's 4) or separate propose and prevote bases are the obvious
variants. Run them only after the per-message cost is reduced (persistent peer connections),
because otherwise they measure the same noise.

**Not shown.** A real WAN (these are injected sleeps on one machine), throughput, other
validator counts, or any comparison with another chain.

## 2. Availability and safety under correlated failures

**Question.** What does the product quorum (3 + 3 on 4 Warp + 4 Weft) buy or cost against a flat
6-of-8 quorum on the same eight validators, when failures are correlated per axis or per region?

**Method.** `python3 -I verification/availability_correlated.py --json <file>` enumerates all
2^8 fault sets exactly; `verification/test_availability_correlated.py` checks it against counts
and closed forms worked out by hand (9 checks). Predicates:
- live (crash faults): product needs at least 3 up on each axis; flat needs at least 6 of 8.
- unsafe (Byzantine faults): product needs at least 2 faulty on BOTH axes (two 3-of-4 quorums
  share 2 per axis); flat needs at least 4 faulty.

The same p is read as a crash probability in the live column and as a Byzantine probability in
the unsafe column. Models:
- independent(p);
- group shock (each group hit with probability q, and a hit group fails entirely, c = 1), where
  the groups are either the two axes or two mixed regions of 2 Warp + 2 Weft;
- Beta-Binomial within each axis with intra-class correlation rho.

**Placement counts.**
- With 2 crashed, the product rule is live in 16/28 placements and the flat rule in 28/28.
- With 3 Byzantine, the product rule is unsafe in 0/56.
- With 4 Byzantine, the product rule is unsafe in 36/70 and the flat rule in 70/70.

**Probabilities at p = 0.01** (`probes/availability/availability.json` has p = 0.001, 0.01 and
0.05):

| Model | P(not live), product | P(not live), flat | P(unsafe), product | P(unsafe), flat |
|---|---|---|---|---|
| independent | 1.2e-3 | 5.4e-5 | 3.5e-7 | 6.8e-7 |
| axis shock q = 0.001 | 3.2e-3 | 2.1e-3 | 2.5e-6 | 2.0e-3 |
| axis shock q = 0.01 | 2.1e-2 | 2.0e-2 | 1.1e-4 | 2.0e-2 |
| region shock q = 0.01 | 2.1e-2 | 2.0e-2 | 2.0e-2 | 2.0e-2 |
| Beta-Binomial rho = 0.1 | 1.0e-2 | 1.6e-3 | 2.5e-5 | 1.7e-4 |
| Beta-Binomial rho = 0.3 | 1.9e-2 | 6.8e-3 | 8.8e-5 | 1.8e-3 |

**Reading.**
1. Liveness: the product rule is worse in every model. With independent failures it is about
   22× more likely to stall, and correlation within an axis widens the gap. Under whole-group
   shocks both rules are dominated by q.
2. Safety: with independent faults the product rule is about 2× safer (3.5e-7 against 6.8e-7).
   The large advantage needs compromise correlated per axis, as with one client implementation
   or one operator per axis. Then a whole axis turning Byzantine stalls it but cannot fork it:
   about 180× safer at q = 0.01. When the correlated unit mixes the axes (regions of 2 + 2) the
   advantage is gone and the liveness cost stays.
3. So the product rule pays only if the axes are deployed as independent trust domains:
   different implementations, operators and keys per axis. Each axis must then be spread so
   that no single crash domain holds two of its members. Nothing in the testnet enforces either.

**Not modelled.** Repair times (these are probabilities of a state at one instant), the witness
fence's own availability (3 of 4, a separate term), mixed crash-and-Byzantine sets.

## 3. Bootstrap registration on all four witnesses (change 30)

This closes RESTART_WAIT_EMPTY_WITNESS by the route the owner's acceptance criterion names
("registration of every key on all four witnesses at bootstrap so that no honest witness is ever
empty for an active key; a failing test would come first").

- **Mechanism.**
  - A signer database that has signed nothing, committed nothing and journalled nothing
    registers its key first: an ADVANCE at (height 0, seq 0, rounds −1, lock Nil) under
    `registration_digest(key)`.
  - First every witness is asked what it holds for the key. Nothing is written unless all four
    answer, each holding nothing or exactly this registration. If any holds anything else, the
    key has a history: the signer is quarantined (final) and no witness is written to. If any
    does not answer, the start-up is undecided and the node retries, again with nothing written.
  - Then every witness of the set must store it and return a receipt; three are not enough. The
    database records the registration only after that.
  - The query-first step came from the contract review of `cf68550`, which found a real safety
    defect in the first form. That form sent the seq-0 ADVANCE at once, so a registration that
    failed overall still left the registration on witnesses that had lost their databases. The
    start-up replay of change 27 then took them for witnesses that were behind and brought them
    up to a stale copy's state. With two wiped witnesses that copy started, in a round it had
    already signed in: the case an earlier review blocked for change 27. The test
    `test_a_failed_registration_writes_nothing_so_a_stale_copy_stays_refused` failed on
    `cf68550` and passes now.
  - **Not closed: the window between the query and the write.** A second contract review, of
    `e7810f1`, found it. The query-first check holds at query time only. Inside one exchange
    (1.5 s) the key's history can move on and witnesses can lose their databases; the
    registration write then puts back the state they held before, and they look behind. With
    two wiped witnesses and a second live copy of the key in that window, a stale copy at seq 2
    started while the real history was at seq 4
    (`probes/fence-limits/registration_race_probe.py`, output `.e7810f1.out`). This is the
    restored-backup limit reached by another way: two faulty witnesses plus an operator's
    second copy.

    It would close with a narrower change-27 replay: bring witnesses up only when at least two
    already hold the exact state. That changes a behaviour an existing test checks, so it is
    left to the owner.
  - No operation has seq 0. A witness that holds anything for the key refuses the request, and
    one that holds this registration answers it as a replay.
  - The node turns this on (`bootstrap_registration`, default true in the node configuration).
    The signer class defaults to off, so the existing unit tests and their fakes run unchanged.
- **Effect.**
  - An honest witness of a registered key holds at least the registration, which is an older
    state, so the start-up replay of change 27 brings it up.
  - A witness that holds nothing for a registered key has lost its database. The rule that
    nothing is written to a witness that holds nothing for the key stays as it was.
  - The accepted wait (two hold the state, one never received a request, one down) now starts.
    So does the sibling case (two hold it, one lost its database, one never received a request,
    none down), which was quarantined before.
- **Tests.** `verification/test_p5_registration.py` runs real witness daemons that are stopped,
  restarted and wiped. On the code before change 30 the registration tests fail, and the two
  unregistered cases still give the recorded wait and quarantine. On the new code all 11 checks
  pass, among them:
  - a fresh database for a key with history is quarantined, and nothing is written to a wiped
    witness;
  - a failed registration writes nothing, so a stale copy with two wiped witnesses stays refused;
  - a database copied at registration is refused once the key has signed;
  - registration needs all four witnesses and records nothing until then.

  The crash matrix of 826 SIGKILL stops was re-run with `--registration`; its result is in
  `probes/fence-limits/crash_matrix.registration.out`.
- **What it costs, and what it does not change.**
  - A new key cannot start while any witness is down. One faulty witness can keep new
    validators from starting, but it cannot make them sign. One lying witness can also make a
    fresh key's refusal final (`RegistrationRefused`) where it used to be a wait.
  - A witness restored to the registration-only state now looks like one that is behind, so it
    joins the existing restored-backup limit (two restored witnesses and one that lies bring a
    signer that is behind to three).
  - Keys whose databases predate change 30 are not registered and behave as before.

## 4. Ed25519 by OpenSSL's libcrypto (change 31)

- **What changed.** Signing and verification go through the system's libcrypto (EVP raw Ed25519
  keys) via ctypes. That is stdlib only, plus the libcrypto the openssl CLI already needs.
- **Checks.**
  - The loader refuses a library that does not reproduce RFC 8032 test 1.
  - `verification/test_ed25519_libcrypto.py` (7 checks): RFC 8032 tests 1 to 3; byte-for-byte
    agreement with the pure-Python code on 200 keys and messages; rejection of flipped bits,
    wrong lengths and S + L.
- **Backend choice.** `WOVEN_ED25519_BACKEND=python` keeps the old code, `=openssl` requires
  libcrypto, and unset uses libcrypto when it loads. Results files record which backend ran.
- **Speed.** `probes/ed25519-speed/speed.out`, measured on 4 CPUs while other tests ran:
  - signing: 160 µs against 5.3 ms in pure Python;
  - verifying, without the pure-Python cache: 229 µs against 5.4 ms.
- **Caveats.**
  - Constant-time behaviour is OpenSSL's claim for its curve25519 code; no test here shows it.
  - Validators that use different backends could disagree on edge-case encodings that RFC 8032
    leaves open, so one deployment should use one backend.
