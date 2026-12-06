"""Compare, between curve25519-dalek 5.0.0 and 5.1.0, the exact source text of the functions the
owner's ruling names (and the ones ed25519-dalek 3.0.0's verify_strict and this repository's
boundary reach), plus build.rs. Each function is cut from `fn <name>` to its matching closing brace.
Usage: python3 -I named_functions.py <5.0.0 source root> <5.1.0 source root>"""
import hashlib
import sys
from pathlib import Path

assert __debug__, "run without -O"

TARGETS = [
    ("src/edwards.rs", "fn decompress(&self)"),
    ("src/edwards.rs", "fn step_1("),
    ("src/edwards.rs", "fn step_2("),
    ("src/edwards.rs", "fn is_torsion_free(&self)"),
    ("src/edwards.rs", "fn is_small_order(&self)"),
    ("src/edwards.rs", "fn mul_by_cofactor(&self)"),
    ("src/edwards.rs", "fn mul_by_pow_2(&self"),
    ("src/edwards.rs", "fn compress(&self)"),
    ("src/edwards.rs", "fn vartime_double_scalar_mul_basepoint("),
    ("src/scalar.rs", "fn from_canonical_bytes("),
    ("src/scalar.rs", "fn from_bytes_mod_order_wide("),
    ("src/scalar.rs", "fn is_canonical(&self)"),
    ("src/field.rs", "fn sqrt_ratio_i("),
    ("src/field.rs", "fn invert(&self)"),
    ("src/backend/serial/scalar_mul/variable_base.rs", "fn mul("),
    ("src/backend/serial/u64/field.rs", "fn mul(self"),
    ("src/backend/serial/u64/field.rs", "fn reduce("),
    ("src/backend/serial/u64/field.rs", "fn from_bytes("),
    ("src/backend/serial/u64/field.rs", "fn to_bytes("),
]


# Controls: functions the 5.1.0 diff does change (refactors). Each must be reported CHANGED, or the
# comparison above could not tell a change from none.
CONTROLS = [
    ("src/backend/serial/u64/field.rs", "fn pow2k("),
    ("src/backend/serial/u64/field.rs", "fn square(&self)"),
    ("src/backend/serial/u64/field.rs", "fn negate(&mut self)"),
    ("src/backend/serial/scalar_mul/vartime_double_base.rs", "pub fn mul("),
]


def cut(text: str, sig: str) -> str:
    """Every occurrence of `sig`, each cut to its matching closing brace, joined in file order."""
    parts, i = [], text.find(sig)
    while i >= 0:
        j = text.index("{", i)
        depth = 0
        for k in range(j, len(text)):
            depth += {"{": 1, "}": -1}.get(text[k], 0)
            if depth == 0:
                parts.append(text[i:k + 1])
                break
        else:
            raise AssertionError(f"unbalanced {sig!r}")
        i = text.find(sig, i + 1)
    return "\n----\n".join(parts)


def main(a: Path, b: Path) -> int:
    changed = 0
    for rel, sig in TARGETS:
        x, y = cut((a / rel).read_text(), sig), cut((b / rel).read_text(), sig)
        assert x, f"{sig!r} not found in 5.0.0 {rel}"
        assert y, f"{sig!r} not found in 5.1.0 {rel}"
        same = x == y
        changed += not same
        n = y.count("\n----\n") + 1
        print(f"{'identical' if same else 'CHANGED  '} {hashlib.sha256(y.encode()).hexdigest()[:16]} {rel} {sig} x{n}")
    for rel in ("build.rs",):
        same = (a / rel).read_bytes() == (b / rel).read_bytes()
        changed += not same
        print(f"{'identical' if same else 'CHANGED  '} {hashlib.sha256((b / rel).read_bytes()).hexdigest()[:16]} {rel} (whole file)")
    print(f"{changed} of {len(TARGETS) + 1} changed")
    for rel, sig in CONTROLS:
        x, y = cut((a / rel).read_text(), sig), cut((b / rel).read_text(), sig)
        assert x and y and x != y, f"control {sig!r} in {rel} not reported as changed"
        print(f"control CHANGED as expected: {rel} {sig}")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
