"""The serializability checker of spec 8.6: is a concurrent history explained by one serial order?

A burst sends requests (ADVANCE and QUERY, on one or more keys) over simultaneous connections
to one witness. The witness serializes them (the reference with `db_lock`, Rust with the store's
mutex), so some order of the requests, run one at a time through the store rule from the prior
rows, must give every observed outcome and the final rows.

- `store_rule(row, request)`: one request against one key's row, as the reference's
  `witness_store_advance` and its QUERY read decide (spec 4.1 H11 to H13, H15, H16), and as the
  kernel's `store_rule` does. Its outcome is ("receipt", key, state), ("error", code); the new
  row is the stored tuple or None. A request outside the burst domain (another op, `v` other than
  2, not storable) raises ValueError: the bursts send none, and the checker makes no claim there.
  `test_history.py` checks it against the reference's own function on a real database.
- `admissible(requests, outcomes, final_row, prior, times=None)`: the first serial order (a list
  of request indexes) that `store_rule` replays to exactly `outcomes` and `final_row`, or None.
  Exact: it tries every order (`itertools.permutations`, at most 8! = 40,320), abandoning an
  order at its first step whose outcome differs. Silence and every outcome the rule cannot give
  are never explained. With `times`, a list of `(t_send_ns, t_done_ns or None)` per request
  (ruling R16, spec 12.6), only linearizable orders count: an order that places b before a is
  abandoned when a has a reply and t_done(a) < t_send(b) (a's reply was complete before b's
  first byte was sent). A request without a reply time (None) imposes no order.
- `real_time_pairs(times)`: the pairs (a, b) that the real-time order fixes, a before b.
- `two_accepted(requests, outcomes)`: the local invariant not(Accepted(x) and Accepted(y)) for
  x != y at one (key, h, seq), over every receipt with a non-empty digest (the QUERY answer of
  an empty key, the nothing-state, has digest "" and backs nothing; CI-0). Local to one witness;
  it is not end-to-end safety.
- `check(..., times=None)`: both, raising AssertionError `VIOLATION:two_accepted_at_one_seq: ...`,
  `VIOLATION:not_serializable: ...` (no order of the requests explains the history) or, with
  `times`, `VIOLATION:not_linearizable: ...` (some order explains it, and every such order
  violates the real-time order).

`prior` and `final_row` are a row (a 6-tuple or None) when every request names one key, else a
dict {key: row or None}; a key missing from the dict has no row. Stdlib only.
"""
import itertools
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

NOTHING = (0, 0, -1, -1, "Nil", "")
MAX_REQUESTS = 8
INT_LIMIT = 2 ** 63
LOCK_VAL_MAX = 4096
_HEX = frozenset("0123456789abcdef")
LAST_STATS: Dict[str, int] = {"orders": 0}

Row = Optional[Tuple[Any, ...]]
Outcome = Tuple[Any, ...]


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _storable(p: Dict[str, Any]) -> bool:
    """The reference's `witness_request_storable` (change 14, change 24)."""
    h, seq, mr, lr, lv, d = (p.get(k) for k in ("height", "seq", "max_round", "lock_round", "lock_val", "op_digest"))
    if not (all(_is_int(x) for x in (h, seq, mr, lr)) and isinstance(lv, str)):
        return False
    if not (isinstance(d, str) and len(d) == 64 and all(c in _HEX for c in d)):
        return False
    if not (0 <= h < INT_LIMIT and 0 <= seq < INT_LIMIT and -1 <= mr < INT_LIMIT and -1 <= lr < INT_LIMIT):
        return False
    try:
        n = len(lv.encode("utf-8"))
    except UnicodeEncodeError:
        return False
    return 0 < n <= LOCK_VAL_MAX


def store_rule(row: Row, p: Dict[str, Any]) -> Tuple[Outcome, Row]:
    """(outcome, row after) of request `p` on its key's `row`."""
    kid = p.get("key_id")
    if not isinstance(kid, str):
        raise ValueError(f"outside the burst domain (key_id): {p!r}")
    if p.get("op") == "QUERY":
        return ("receipt", kid, tuple(row) if row is not None else NOTHING), row
    if p.get("op") != "ADVANCE" or p.get("v") != 2 or type(p.get("v")) is not int or not _storable(p):
        raise ValueError(f"outside the burst domain: {p!r}")
    new = (p["height"], p["seq"], p["max_round"], p["lock_round"], p["lock_val"], p["op_digest"])
    if row is not None:
        h, seq = new[0], new[1]
        if h < row[0] or seq < row[1]:
            return ("error", "monotonic_regression"), row
        if (h, seq) == (row[0], row[1]):
            if new[2:] == tuple(row[2:]):
                return ("receipt", kid, new), row
            return ("error", "conflicting_equal_sequence_advance"), row
    return ("receipt", kid, new), new


def _keys(requests: Sequence[Dict[str, Any]]) -> List[str]:
    return sorted({p.get("key_id") for p in requests}, key=repr)


def _rows(rows, keys: List[str], what: str) -> Dict[str, Row]:
    if isinstance(rows, dict):
        return {k: (None if rows.get(k) is None else tuple(rows[k])) for k in keys}
    if len(keys) != 1:
        raise ValueError(f"{what}: requests name {len(keys)} keys, so give a dict of rows")
    return {keys[0]: None if rows is None else tuple(rows)}


def _norm(o) -> Outcome:
    if o is None:
        return ("silence",)
    o = tuple(o)
    if o and o[0] == "receipt":
        return ("receipt", o[1], tuple(o[2]))
    return o


def _must_follow(times, n: int) -> List[int]:
    """[bitmask of the requests that must precede b, for each b]: a precedes b when a has a
    reply time and t_done(a) < t_send(b) (spec 12.6). `times` is validated here."""
    times = list(times)
    if len(times) != n:
        raise ValueError(f"{n} requests and {len(times)} times")
    for t in times:
        if not (isinstance(t, (tuple, list)) and len(t) == 2 and _is_int(t[0])
                and (t[1] is None or (_is_int(t[1]) and t[1] >= t[0]))):
            raise ValueError(f"a time is (t_send_ns, t_done_ns >= t_send_ns or None): {t!r}")
    return [sum(1 << a for a in range(n) if a != b and times[a][1] is not None and times[a][1] < times[b][0])
            for b in range(n)]


def real_time_pairs(times) -> List[Tuple[int, int]]:
    """[(a, b)]: every pair the real-time order fixes, a before b (spec 12.6)."""
    before = _must_follow(times, len(list(times)))
    return [(a, b) for b, m in enumerate(before) for a in range(len(before)) if m >> a & 1]


def admissible_orders(requests, outcomes, final_row, prior, times=None) -> Iterator[List[int]]:
    """Every serial order that replays to `outcomes` and `final_row`, and, with `times`,
    respects the real-time order (see the module doc)."""
    requests = list(requests)
    outcomes = [_norm(o) for o in outcomes]
    n = len(requests)
    if n != len(outcomes):
        raise ValueError(f"{n} requests and {len(outcomes)} outcomes")
    if n > MAX_REQUESTS:
        raise ValueError(f"at most {MAX_REQUESTS} requests ({n} given)")
    before = [0] * n if times is None else _must_follow(times, n)
    keys = _keys(requests)
    start = _rows(prior, keys, "prior")
    final = _rows(final_row, keys, "final_row")
    for p in requests:      # every request in the domain, before any order is tried
        store_rule(None, p)
    LAST_STATS["orders"] = 0
    for perm in itertools.permutations(range(n)):
        LAST_STATS["orders"] += 1
        rows = dict(start)
        placed = 0
        for i in perm:
            if before[i] & ~placed:     # a request that must precede i is not yet placed
                break
            placed |= 1 << i
            p = requests[i]
            out, rows[p["key_id"]] = store_rule(rows[p["key_id"]], p)
            if out != outcomes[i]:
                break
        else:
            if rows == final:
                yield list(perm)


def admissible(requests, outcomes, final_row, prior, times=None) -> Optional[List[int]]:
    """The first admissible serial order, or None if no order of the requests explains the
    history (with `times`: no linearizable order)."""
    for order in admissible_orders(requests, outcomes, final_row, prior, times):
        return order
    return None


def two_accepted(requests, outcomes) -> List[Tuple[str, Any, Any, List[tuple]]]:
    """[(key, h, seq, [states])] for every (key, h, seq) at which receipts with a non-empty
    digest name more than one state."""
    seen: Dict[Tuple[str, Any, Any], set] = {}
    for o in outcomes:
        o = _norm(o)
        if o[0] != "receipt" or not o[2][5]:
            continue
        seen.setdefault((o[1], o[2][0], o[2][1]), set()).add(o[2])
    return [(k, h, s, sorted(v, key=repr)) for (k, h, s), v in sorted(seen.items(), key=repr) if len(v) > 1]


def check(requests, outcomes, final_row, prior, where: str = "", times=None) -> List[int]:
    """`two_accepted` and `admissible` (with `times`, also linearizable); the admissible order,
    or AssertionError with a VIOLATION prefix."""
    two = two_accepted(requests, outcomes)
    if two:
        raise AssertionError(f"VIOLATION:two_accepted_at_one_seq: {where} receipts for different states at one "
                             f"(key, h, seq): {two}; requests {list(requests)}; outcomes {list(outcomes)}")
    order = admissible(requests, outcomes, final_row, prior)
    if order is None:
        raise AssertionError(f"VIOLATION:not_serializable: {where} no serial order of {len(requests)} requests explains "
                             f"the outcomes and the final row; requests {list(requests)}; outcomes {list(outcomes)}; "
                             f"prior {prior!r}; final {final_row!r}")
    if times is None:
        return order
    linear = admissible(requests, outcomes, final_row, prior, times)
    if linear is None:
        raise AssertionError(f"VIOLATION:not_linearizable: {where} every serial order of {len(requests)} requests "
                             f"that explains the outcomes (e.g. {order}) violates the real-time order "
                             f"(t_done(a) < t_send(b) requires a before b); times {list(times)}; "
                             f"requests {list(requests)}; outcomes {list(outcomes)}")
    return linear
