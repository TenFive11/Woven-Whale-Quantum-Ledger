"""A circuit breaker supplied to this project (not in the repo) updates an exponentially weighted
mean and variance with the new residual and then scores that same residual. This script
re-implements only that update rule and measures the score.

How often, and by how much, does that breaker's z exceed 3.0 at alpha = 0.1?
Algebra: z^2 = (1-a) d^2 / (v + a d^2) <= (1-a)/a, with equality only when v = 0 (no variance history)."""
import math, random
EPS, A = 1e-9, 0.1

def zs(seq):
    mean, var, out = None, 0.0, []
    for r in seq:
        if mean is None:
            mean = r; out.append(0.0); continue
        d = r - mean
        mean += A * d
        var = (1.0 - A) * (var + A * d * d)
        out.append(abs(r - mean) / (math.sqrt(max(var, 0.0)) + EPS))
    return out

rng = random.Random(5)
cases = {"noisy history then spike": 0, "constant history then step": 0, "second sample ever": 0}
trips = dict.fromkeys(cases, 0); excess = 0.0; N = 20000
for _ in range(N):
    scale = 10 ** rng.uniform(-3, 9)
    hist = [rng.gauss(100, 5) for _ in range(40)]
    for name, seq in (("noisy history then spike", hist + [100 + scale * 1e6]),
                      ("constant history then step", [100.0] * 40 + [100.0 + scale]),
                      ("second sample ever", [100.0, 100.0 + scale])):
        z = zs(seq)[-1]
        cases[name] = max(cases[name], z)
        if z > 3.0:
            trips[name] += 1; excess = max(excess, z - 3.0)
for k in cases:
    print(f"{k:<28} max z = {cases[k]:.15f}   z > 3.0 in {trips[k]}/{N} ({100*trips[k]/N:.1f}%)")
print(f"largest excess over 3.0: {excess:.3e}  (one unit in the last place of 3.0 is {math.ulp(3.0):.3e})")
# A 10-sigma spike after an ordinary noisy history, the case the breaker is for:
h = [rng.gauss(0, 1) for _ in range(200)]
for k in (5, 10, 100, 1e6):
    print(f"spike of {k:g} sigma after 200 noisy samples: z = {zs(h + [k])[-1]:.6f}")
