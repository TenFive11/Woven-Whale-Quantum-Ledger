"""Seeded mutation generator (spec 5.5, Sources -> Mutated). Stdlib only.

Deterministic: one random.Random(seed) drives everything. A mutated vector keeps its parent's
witness, bound key (D1), seed and initial state; only the request bytes change. The generator never
produces nesting deeper than 1,000 (D2).
"""
import base64
import copy
import json
import random
import time

from vectors import dump_vector, json_depth, request_bytes  # noqa: F401  (dump_vector re-exported)

MAX_DEPTH = 1000
MAX_REQUEST = 200_000
MAX_STEPS = 8

OPERATORS = (
    "flip_bit", "insert_byte", "delete_byte", "truncate", "duplicate_span",
    "dup_key", "respell_number", "escape_string", "retype_field", "drop_field", "add_field",
    "whitespace", "op_change", "key_change",
    "seq_replay", "seq_conflict", "seq_regression",
)

DIGEST = "ab" * 32
INT_FIELDS = ("v", "height", "seq", "max_round", "lock_round")
STR_FIELDS = ("lock_val", "op_digest", "key_id", "op")
ORDER = ("op", "v", "key_id", "height", "seq", "max_round", "lock_round", "lock_val", "op_digest")
SPECIAL_BYTES = (b'"', b"\\", b"{", b"}", b"[", b"]", b",", b":", b"\n", b"\r", b"\t", b" ", b"\x00", b"\x01",
                 b"\x7f", b"\xff", b"\xc3", b"\xed", b"\xef", b"0", b"-", b"e", b".", b"u")


def _rawstr(s: str) -> str:
    return json.dumps(s)


def _fresh(rng) -> bytes:
    """A valid ADVANCE request with random small state values."""
    f = {"op": '"ADVANCE"', "v": "2", "key_id": '"w1"', "height": str(rng.randint(1, 3)),
         "seq": str(rng.randint(1, 6)), "max_round": str(rng.randint(0, 3)),
         "lock_round": str(rng.randint(-1, 2)), "lock_val": _rawstr(rng.choice(["Nil", "A", "Other", "é"])),
         "op_digest": _rawstr(rng.choice([DIGEST, "cd" * 32]))}
    return _serialise([(_rawstr(k), f[k]) for k in ORDER], b"\n")


def _serialise(pairs, tail=b"\n") -> bytes:
    return ("{" + ",".join('%s:%s' % (k, v) for k, v in pairs) + "}").encode("utf-8", "surrogatepass") + tail


def _parse(req: bytes):
    """Top-level (raw key, raw value) pairs of a JSON object request, or None."""
    try:
        d = json.loads(req.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(d, dict):
        return None
    return [(_rawstr(k), json.dumps(v)) for k, v in d.items()]


def _pairs(rng, req: bytes):
    p = _parse(req)
    return p if p else _parse(_fresh(rng))


def _unkey(raw: str) -> str:
    return json.loads(raw)


def _find(pairs, names):
    idx = [i for i, (k, _) in enumerate(pairs) if _unkey(k) in names]
    return idx


# ----- byte operators: f(rng, req) -> bytes -----

def flip_bit(rng, req):
    if not req:
        return req
    i = rng.randrange(len(req))
    return req[:i] + bytes([req[i] ^ (1 << rng.randrange(8))]) + req[i + 1:]


def insert_byte(rng, req):
    i = rng.randint(0, len(req))
    b = rng.choice(SPECIAL_BYTES) if rng.random() < 0.7 else bytes([rng.randrange(256)])
    return req[:i] + b + req[i:]


def delete_byte(rng, req):
    if not req:
        return req
    i = rng.randrange(len(req))
    return req[:i] + req[i + 1:]


def truncate(rng, req):
    return req[:rng.randint(0, max(0, len(req) - 1))]


def duplicate_span(rng, req):
    if not req:
        return req
    i = rng.randrange(len(req))
    j = min(len(req), i + rng.choice([1, 2, 5, 20, 100, 1000]))
    return req[:j] + req[i:j] + req[j:]


# ----- JSON operators: f(rng, req) -> bytes -----

def _tail(req):
    return b"\n" if req.endswith(b"\n") else b""


def dup_key(rng, req):
    pairs = _pairs(rng, req)
    i = rng.randrange(len(pairs))
    k, v = pairs[i]
    nv = v if rng.random() < 0.3 else rng.choice(["0", "1", "2", "9", '"x"', "null", "-1", '"w2"', '"Nil"'])
    pairs.insert(rng.choice([i, i + 1, len(pairs)]), (k, nv))
    return _serialise(pairs, _tail(req) or b"\n")


def _respellings(rng, n):
    neg = rng.random() < 0.3
    sign = "-" if neg else ""
    digits = rng.choice([30, 4299, 4300, 4301, 4300, 4301])
    return rng.choice([
        "%d.0" % n, "%de0" % n, "%dE0" % n, "0%d" % abs(n) if n >= 0 else "-0%d" % abs(n), "-0", "-0.0", "+%d" % abs(n),
        sign + "9" * 30, sign + "1" + "0" * (digits - 1), sign + "9" * digits,
        "true", "false", "NaN", "Infinity", "-Infinity", "1e400", "%d.5" % n, "1_0", "0x10", "9223372036854775807",
        "9223372036854775808", "-9223372036854775808", "-9223372036854775809", "18446744073709551616"])


def respell_number(rng, req):
    pairs = _pairs(rng, req)
    idx = _find(pairs, INT_FIELDS) or list(range(len(pairs)))
    i = rng.choice(idx)
    try:
        n = int(json.loads(pairs[i][1]))
    except (ValueError, TypeError, OverflowError):
        n = rng.randint(0, 5)
    pairs[i] = (pairs[i][0], _respellings(rng, n))
    return _serialise(pairs, _tail(req) or b"\n")


def _escaped(rng, s: str) -> str:
    """JSON string text (with quotes) for s plus one nasty spelling."""
    body = json.dumps(s, ensure_ascii=False)[1:-1]
    extra = rng.choice([
        lambda: "".join("\\u%04x" % ord(c) if c.isascii() and c.isalnum() and rng.random() < .7 else c for c in body) or "\\u0041",
        lambda: body + "\\/" + "a",
        lambda: "\\/" + body,
        lambda: body + "\\ud800",
        lambda: body + "\\udc00" + "x",
        lambda: body + "\\ud83d\\ude00",
        lambda: body + "\U0001F600",
        lambda: body + "\\ud83d",
        lambda: body + "\\ude00\\ud83d",
        lambda: body + "\x01",
        lambda: body + "\\u0001",
        lambda: body + "\x7f",
        lambda: body + "\\u007f",
        lambda: body + "\\u00e9" + "e\\u0301",
        lambda: body + "é",
        lambda: body + "\\n\\t\\\\\\\"",
        lambda: body + "\\x41",
        lambda: body + "\\u00",
    ])()
    return '"' + extra + '"'


def escape_string(rng, req):
    pairs = _pairs(rng, req)
    idx = _find(pairs, STR_FIELDS) or list(range(len(pairs)))
    i = rng.choice(idx)
    try:
        cur = json.loads(pairs[i][1])
    except ValueError:
        cur = "Nil"
    if not isinstance(cur, str):
        cur = "Nil"
    try:
        cur.encode("utf-8")
    except UnicodeEncodeError:
        cur = "Nil"
    pairs[i] = (pairs[i][0], _escaped(rng, cur))
    return _serialise(pairs, _tail(req) or b"\n")


RETYPES = ("null", "true", "false", "[]", "{}", '"3"', "1.5", '""', "[1]", '{"a":1}', "0", "-1", '"ADVANCE"', "2", '"2"')


def retype_field(rng, req):
    pairs = _pairs(rng, req)
    i = rng.randrange(len(pairs))
    pairs[i] = (pairs[i][0], rng.choice(RETYPES))
    return _serialise(pairs, _tail(req) or b"\n")


def drop_field(rng, req):
    pairs = _pairs(rng, req)
    del pairs[rng.randrange(len(pairs))]
    return _serialise(pairs, _tail(req) or b"\n")


def add_field(rng, req):
    pairs = _pairs(rng, req)
    key = rng.choice(["x", "extra", "op", "v", "key_id", "seq", "", "é", "a b", "height "])
    if rng.random() < 0.5:
        val = rng.choice(RETYPES + ('"' + "z" * 100 + '"',))
    else:
        n = rng.choice([1, 2, 3, 10, 100, 500, 998, 999])
        n = min(n, MAX_DEPTH - 1)
        inner = rng.choice(["", "1", '"a"', "null"])
        if rng.random() < 0.5:
            val = "[" * n + inner + "]" * n
        else:
            val = '{"a":' * n + (inner or "1") + "}" * n
    pairs.insert(rng.randint(0, len(pairs)), (_rawstr(key), val))
    return _serialise(pairs, _tail(req) or b"\n")


def whitespace(rng, req):
    kind = rng.choice(["json", "json", "nonjson", "bom", "trailing", "nonl"])
    if kind == "bom":
        return b"\xef\xbb\xbf" + req
    if kind == "trailing":
        return req.rstrip(b"\n") + rng.choice([b" x", b"{}", b",", b" \n", b"\n{}", b"  1", b"\x00"]) + rng.choice([b"\n", b""])
    if kind == "nonl":
        return req.rstrip(b"\n")
    ws = rng.choice([b" ", b"\t", b"\r", b"\n", b"  \t", b"\r\n"]) if kind == "json" else rng.choice(
        [b"\x0b", b"\x0c", b"\xc2\xa0", b"\xe2\x80\x83", b"\x1c", b"\x1f", b"\x00", b"\xe3\x80\x80", b"\xef\xbb\xbf"])
    spots, in_str, esc = [], False, False
    for i, b in enumerate(req):
        if in_str:
            if esc:
                esc = False
            elif b == 0x5C:
                esc = True
            elif b == 0x22:
                in_str = False
        elif b == 0x22:
            in_str = True
        elif b in b"{[,:}]":
            spots += [i, i + 1]
    if not spots:
        return req + ws
    i = rng.choice(spots)
    return req[:i] + ws + req[i:]


OPS = ('"ADVANCE"', '"PING"', '"QUERY"', '"SEED"', '"SEED_CHALLENGE"', '"advance"', '"ADVANCE "', '"FOO"', '""',
       "1", "null", "[]", '["ADVANCE"]', "true", '{"op":"ADVANCE"}')


def op_change(rng, req):
    pairs = _pairs(rng, req)
    idx = _find(pairs, ("op",))
    raw = rng.choice(OPS)
    if idx:
        pairs[idx[0]] = (pairs[idx[0]][0], raw)
    else:
        pairs.insert(0, ('"op"', raw))
    return _serialise(pairs, _tail(req) or b"\n")


KEYS = ('"w2"', '"W1"', '"w1 "', '""', '"True"', '"None"', "1", "null", '["w1"]', '"w1\\u0000"', '" w1"', "true",
        '{"k":"w1"}', '"w11"', '"w"', '"\\u0077\\u0031"')


def key_change(rng, req):
    pairs = _pairs(rng, req)
    idx = _find(pairs, ("key_id",))
    raw = rng.choice(KEYS)
    if idx:
        pairs[idx[0]] = (pairs[idx[0]][0], raw)
    else:
        pairs.insert(rng.randint(0, len(pairs)), ('"key_id"', raw))
    return _serialise(pairs, _tail(req) or b"\n")


# ----- sequence operators: f(rng, steps) -> steps -----

def seq_replay(rng, steps):
    i = rng.randrange(len(steps))
    out = list(steps)
    for _ in range(rng.choice([1, 1, 2])):
        out.insert(rng.randint(i + 1, len(out)), steps[i])
    return out


def _after(rng, steps, edit):
    i = rng.randrange(len(steps))
    pairs = _pairs(rng, steps[i])
    edit(pairs)
    out = list(steps)
    out.insert(rng.randint(i + 1, len(out)), _serialise(pairs))
    return out


def _set(pairs, name, raw):
    idx = _find(pairs, (name,))
    if idx:
        pairs[idx[0]] = (pairs[idx[0]][0], raw)
    else:
        pairs.append((_rawstr(name), raw))


def _num(pairs, name, default):
    idx = _find(pairs, (name,))
    try:
        n = int(json.loads(pairs[idx[0]][1]))
        return n if abs(n) < 10 ** 30 else default
    except (IndexError, ValueError, TypeError, OverflowError):
        return default


def seq_conflict(rng, steps):
    field = rng.choice(["max_round", "lock_round", "lock_val", "op_digest"])

    def edit(pairs):
        if field == "lock_val":
            _set(pairs, field, rng.choice(['"Other"', '"A"', '"e\\u0301"', '"\\u00e9"', '""']))
        elif field == "op_digest":
            _set(pairs, field, '"' + rng.choice(["cd", "00", "ff"]) * 32 + '"')
        else:
            _set(pairs, field, str(_num(pairs, field, 0) + rng.choice([1, 2, -1])))
    return _after(rng, steps, edit)


def seq_regression(rng, steps):
    def edit(pairs):
        h, s = _num(pairs, "height", 1), _num(pairs, "seq", 3)
        which = rng.choice(["seq", "height", "both", "height_up_seq_down"])
        if which == "seq":
            _set(pairs, "seq", str(s - rng.choice([1, 2, 5])))
        elif which == "height":
            _set(pairs, "height", str(h - 1))
        elif which == "both":
            _set(pairs, "height", str(h - 1))
            _set(pairs, "seq", str(s - 1))
        else:
            _set(pairs, "height", str(h + 1))
            _set(pairs, "seq", str(s - 1))
    return _after(rng, steps, edit)


BYTE_OPS = {"flip_bit": flip_bit, "insert_byte": insert_byte, "delete_byte": delete_byte, "truncate": truncate,
            "duplicate_span": duplicate_span, "dup_key": dup_key, "respell_number": respell_number,
            "escape_string": escape_string, "retype_field": retype_field, "drop_field": drop_field,
            "add_field": add_field, "whitespace": whitespace, "op_change": op_change, "key_change": key_change}
SEQ_OPS = {"seq_replay": seq_replay, "seq_conflict": seq_conflict, "seq_regression": seq_regression}
assert set(BYTE_OPS) | set(SEQ_OPS) == set(OPERATORS)


def _ok(steps) -> bool:
    return (1 <= len(steps) <= MAX_STEPS and all(len(s) <= MAX_REQUEST and json_depth(s) <= MAX_DEPTH for s in steps))


def _apply(rng, name, steps):
    if name in SEQ_OPS:
        return SEQ_OPS[name](rng, steps)
    out = list(steps)
    i = rng.randrange(len(out))
    out[i] = BYTE_OPS[name](rng, out[i])
    return out


def generate(parents: list, seed: int, n_vectors: int) -> list:
    rng = random.Random(seed)
    # a parent already over the depth cap (D2) cannot seed a mutation: its mutants would exceed it too
    parents = [p for p in parents if all(json_depth(request_bytes(s)) <= MAX_DEPTH for s in p["steps"])]
    assert parents, "no parent within the depth cap"
    out = []
    for n in range(n_vectors):
        parent = rng.choice(parents)
        steps = [request_bytes(s) for s in parent["steps"]]
        if len(steps) > MAX_STEPS:
            # a long parent (a captured campaign vector) gives a prefix: no operator could apply to the
            # whole sequence (_ok), and a prefix keeps the parent's initial state meaningful
            steps = steps[:rng.randint(1, MAX_STEPS)]
        want = rng.choice([1, 1, 1, 2, 2, 3])
        applied = []
        for _ in range(want * 4):
            if len(applied) == want:
                break
            name = rng.choice(OPERATORS)
            cand = _apply(rng, name, steps)
            if _ok(cand):
                steps = cand
                applied.append(name)
        for s in steps:
            assert json_depth(s) <= MAX_DEPTH, "generator exceeded depth 1000"
        out.append({
            "id": "mut-%d-%d" % (seed, n), "source": "mutated",
            "provenance": {"parent": parent["id"], "mutator_seed": seed, "ops": applied},
            "witness_id": parent["witness_id"], "bound_key_id": parent["bound_key_id"],
            "seed_hex": parent["seed_hex"], "initial": copy.deepcopy(parent["initial"]),
            "steps": [{"request_b64": base64.b64encode(s).decode("ascii")} for s in steps]})
    return out


def minimise(vector: dict, still_fails, max_calls: int = 10 ** 9, max_seconds: float = 1e9) -> dict:
    """Remove byte chunks from each request, then drop whole steps, while still_fails(candidate) holds.

    The call and time budgets bound the work; when one runs out the best vector so far is returned."""
    cur = copy.deepcopy(vector)
    deadline = time.monotonic() + max_seconds
    calls = 0
    judge = still_fails

    def spent():
        return calls >= max_calls or time.monotonic() > deadline

    def still_fails(c):   # noqa: F811  (budgeted wrapper)
        nonlocal calls
        if spent():
            return False
        calls += 1
        return judge(c)

    def with_step(v, i, data):
        c = copy.deepcopy(v)
        c["steps"][i]["request_b64"] = base64.b64encode(data).decode("ascii")
        return c

    for i in range(len(cur["steps"])):
        data = request_bytes(cur["steps"][i])
        chunk = max(1, len(data) // 2)
        while chunk >= 1:
            pos, changed = 0, False
            while pos < len(data):
                if spent():
                    return cur
                trial = data[:pos] + data[pos + chunk:]
                if trial != data and still_fails(with_step(cur, i, trial)):
                    data, changed = trial, True
                    cur = with_step(cur, i, data)
                else:
                    pos += chunk
            if chunk == 1 and not changed:
                break
            if chunk > 1:
                chunk //= 2
    i = 0
    while len(cur["steps"]) > 1 and i < len(cur["steps"]):
        if spent():
            return cur
        c = copy.deepcopy(cur)
        del c["steps"][i]
        if still_fails(c):
            cur = c
        else:
            i += 1
    return cur
