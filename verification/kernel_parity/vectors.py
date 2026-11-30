"""Vector loader (spec 5.5, decision D1). Stdlib only."""
import base64
import binascii
import gzip
import json
import re
from pathlib import Path

KEY_ID_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
RESERVED = frozenset({"True", "False", "None", "nan", "inf"})
INITIAL_INTS = ("height", "max_seq", "max_round", "lock_round")
INT64 = (-(2 ** 63), 2 ** 63 - 1)
SEED_RE = re.compile(r"[0-9A-Fa-f]{64}")


class VectorError(ValueError):
    pass


def key_id_conforms(s) -> bool:
    return isinstance(s, str) and KEY_ID_RE.fullmatch(s) is not None and s not in RESERVED


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _check(v, line_no: int, seen: set) -> None:
    if not isinstance(v, dict):
        raise VectorError(f"line {line_no}: vector is not an object")
    vid = v.get("id")
    if not isinstance(vid, str):
        raise VectorError(f"line {line_no}: id is missing or not a string")
    if vid in seen:
        raise VectorError(f"vector {vid}: duplicate id")
    seen.add(vid)

    def bad(why):
        raise VectorError(f"vector {vid}: {why}")

    if not isinstance(v.get("source"), str):
        bad("source is missing or not a string")
    if not isinstance(v.get("provenance"), dict):
        bad("provenance is missing or not an object")
    if not isinstance(v.get("witness_id"), str):
        bad("witness_id is missing or not a string")
    if not key_id_conforms(v.get("bound_key_id")):
        bad(f"bound_key_id {v.get('bound_key_id')!r} does not conform (D1)")
    seed = v.get("seed_hex")
    if not isinstance(seed, str) or SEED_RE.fullmatch(seed) is None:
        bad("seed_hex is not 64 hex digits")
    init = v.get("initial", ...)
    if init is ...:
        bad("initial is missing")
    if init is not None:
        if not isinstance(init, dict) or set(init) != set(INITIAL_INTS) | {"lock_val", "op_digest"}:
            bad("initial is neither null nor the six-field object")
        for k in INITIAL_INTS:
            if not _is_int(init[k]) or not INT64[0] <= init[k] <= INT64[1]:
                bad(f"initial.{k} is not an int64")
        if not isinstance(init["lock_val"], str) or not isinstance(init["op_digest"], str):
            bad("initial.lock_val and initial.op_digest must be strings")
        for k in ("lock_val", "op_digest"):
            try:
                init[k].encode("utf-8")
            except UnicodeEncodeError:
                bad(f"initial.{k} cannot be encoded as UTF-8 (lone surrogate)")
    steps = v.get("steps")
    if not isinstance(steps, list):
        bad("steps is missing or not an array")
    for i, s in enumerate(steps):
        if not isinstance(s, dict) or not isinstance(s.get("request_b64"), str):
            bad(f"step {i}: request_b64 is missing or not a string")
        try:
            base64.b64decode(s["request_b64"], validate=True)
        except (binascii.Error, ValueError):
            bad(f"step {i}: request_b64 is not valid base64")


def load_vectors(path) -> list:
    path = Path(path)
    raw = path.read_bytes()
    if path.name.endswith(".gz"):
        raw = gzip.decompress(raw)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise VectorError(f"{path}: not valid UTF-8 ({e})") from None
    out, seen = [], set()
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            v = json.loads(line)
        except ValueError as e:
            raise VectorError(f"line {n}: not valid JSON ({e})") from None
        _check(v, n, seen)
        out.append(v)
    return out


def dump_vector(v) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":")) + "\n"


def request_bytes(step) -> bytes:
    return base64.b64decode(step["request_b64"], validate=True)


def json_depth(data: bytes) -> int:
    """Maximum container nesting outside strings (the root container is depth 1)."""
    depth = best = 0
    in_str = esc = False
    for b in data:
        if in_str:
            if esc:
                esc = False
            elif b == 0x5C:
                esc = True
            elif b == 0x22:
                in_str = False
        elif b == 0x22:
            in_str = True
        elif b in (0x5B, 0x7B):
            depth += 1
            best = max(best, depth)
        elif b in (0x5D, 0x7D):
            depth -= 1
    return best
