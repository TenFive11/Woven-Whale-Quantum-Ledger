"""Writes vectors/handwritten.jsonl (deterministic: no randomness, no clock). Stdlib only.

    python3 -I verification/kernel_parity/make_handwritten.py verification/kernel_parity/vectors/handwritten.jsonl
"""
import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vectors import dump_vector  # noqa: E402

SEED_HEX = bytes(range(32)).hex()
DIGEST = "ab" * 32
STATE = {"height": 1, "max_seq": 3, "max_round": 0, "lock_round": -1, "lock_val": "Nil", "op_digest": DIGEST}
ORDER = ("op", "v", "key_id", "height", "seq", "max_round", "lock_round", "lock_val", "op_digest")
BASE = {"op": '"ADVANCE"', "v": "2", "key_id": '"w1"', "height": "1", "seq": "3", "max_round": "0",
        "lock_round": "-1", "lock_val": '"Nil"', "op_digest": '"' + DIGEST + '"'}


def req(nl=True, **over) -> bytes:
    """A request from raw JSON text per field; a value of None omits the field."""
    f = dict(BASE)
    f.update(over)
    body = "{" + ",".join('"%s":%s' % (k, f[k]) for k in ORDER if f.get(k) is not None) + "}"
    return body.encode("utf-8") + (b"\n" if nl else b"")


def s(text: str) -> str:
    """A JSON string literal as raw text (ASCII-escaped)."""
    import json
    return json.dumps(text)


def op(name, key='"w1"') -> bytes:
    return ('{"op":"%s","key_id":%s}\n' % (name, key)).encode()


def nested(depth: int) -> bytes:
    """A valid request with an extra field x so the whole document has the given depth (root = 1)."""
    n = depth - 1
    return req(nl=False, x=None)[:-1] + b',"x":' + b"[" * n + b"]" * n + b"}\n"


VECTORS: list = []


def add(vid, note, reqs, initial=None):
    if isinstance(reqs, bytes):
        reqs = [reqs]
    VECTORS.append({
        "id": vid, "source": "handwritten", "provenance": {"note": note},
        "witness_id": "wit1", "bound_key_id": "w1", "seed_hex": SEED_HEX, "initial": initial,
        "steps": [{"request_b64": base64.b64encode(r).decode("ascii")} for r in reqs]})


def build() -> list:
    VECTORS.clear()
    st = lambda **kw: dict(STATE, **kw)   # noqa: E731
    # Receipts and state
    add("hw-adv-fresh", "ADVANCE on an empty store is a receipt: the golden case", req())
    add("hw-adv-over-prior", "ADVANCE above a stored lower watermark is a receipt and replaces it",
        req(height="2", seq="4"), initial=st(max_seq=2))
    add("hw-replay", "the exact replay of an applied ADVANCE is the same receipt and changes no state",
        [req(), req()])
    add("hw-conflict-max_round", "equal (height, seq), different max_round: conflict", req(max_round="1"), initial=st())
    add("hw-conflict-lock_round", "equal (height, seq), different lock_round: conflict", req(lock_round="0"), initial=st())
    add("hw-conflict-lock_val", "equal (height, seq), different lock_val: conflict", req(lock_val='"Other"'), initial=st())
    add("hw-conflict-op_digest", "equal (height, seq), different op_digest: conflict",
        req(op_digest='"' + "cd" * 32 + '"'), initial=st())
    add("hw-reg-height", "lower height than stored: monotonic_regression", req(height="1"), initial=st(height=2))
    add("hw-reg-seq", "same height, lower seq than stored: monotonic_regression", req(seq="3"), initial=st(max_seq=5))
    add("hw-reg-height-up-seq-down", "higher height with a lower seq than stored: the reference refuses it (monotonic_regression)", req(height="2", seq="3"),
        initial=st(max_seq=5))
    add("hw-seq-up-round-down", "higher seq with lower rounds than stored: the reference accepts it (receipt)", req(seq="4", max_round="0", lock_round="-1"),
        initial=st(max_round=5, lock_round=2))
    # Dispatch
    add("hw-spoof-other", "key_id of another validator: cross_validator_spoof_refused", req(key_id='"w2"'))
    add("hw-spoof-int", "key_id 1 is str()-ed to '1', not the bound key: spoof refusal", req(key_id="1"))
    add("hw-spoof-null", "key_id null is str()-ed to 'None': spoof refusal", req(key_id="null"))
    add("hw-spoof-missing", "no key_id is '' : spoof refusal", req(key_id=None))
    add("hw-proto-missing", "no v: unsupported_protocol", req(v=None))
    add("hw-proto-3", "v 3: unsupported_protocol", req(v="3"))
    add("hw-proto-true", "v true is not 2: unsupported_protocol", req(v="true"))
    add("hw-proto-float-2.0", "v 2.0 equals 2 in Python: receipt", req(v="2.0"))
    add("hw-proto-20e-1", "v 20e-1 equals 2 in Python: receipt", req(v="20e-1"))
    # Field checks
    add("hw-bad-height-bool", "height true is not an int: bad_request", req(height="true"))
    add("hw-bad-height-float", "height 1.5: bad_request", req(height="1.5"))
    add("hw-bad-height-neg", "height -1: bad_request", req(height="-1"))
    add("hw-bad-height-nan", "height NaN parses as a float: bad_request", req(height="NaN"))
    add("hw-bad-height-30digits", "height of 30 digits is out of range: bad_request", req(height="1" * 30))
    add("hw-bad-seq-2p63", "seq 2**63 is out of range: bad_request", req(seq="9223372036854775808"))
    add("hw-ok-mr-2p63m1", "max_round 2**63-1 is accepted", req(max_round="9223372036854775807"))
    add("hw-bad-mr-m2", "max_round -2: bad_request", req(max_round="-2"))
    add("hw-bad-lv-empty", "empty lock_val: bad_request", req(lock_val='""'))
    add("hw-bad-lv-4097", "4097-byte lock_val: bad_request", req(lock_val='"' + "a" * 4097 + '"'))
    add("hw-bad-lv-surrogate", "lock_val with a lone surrogate escape: bad_request", req(lock_val='"\\ud800"'))
    add("hw-bad-lv-int", "lock_val 5 is not a string: bad_request", req(lock_val="5"))
    add("hw-bad-lv-2049-eacute", "2049 x U+00E9 is 4098 UTF-8 bytes: bad_request", req(lock_val=s("é" * 2049)))
    add("hw-ok-lv-4096", "4096-byte lock_val is accepted", req(lock_val='"' + "a" * 4096 + '"'))
    add("hw-ok-lv-2048-eacute", "2048 x U+00E9 is 4096 UTF-8 bytes: accepted", req(lock_val=s("é" * 2048)))
    add("hw-bad-digest-upper", "upper-case hex op_digest: bad_request", req(op_digest='"' + "AB" * 32 + '"'))
    add("hw-bad-digest-63", "63-char op_digest: bad_request", req(op_digest='"' + "a" * 63 + '"'))
    add("hw-bad-digest-65", "65-char op_digest: bad_request", req(op_digest='"' + "a" * 65 + '"'))
    add("hw-ok-height-neg0", "height -0 is the integer 0", req(height="-0"))
    # Parsing quirks
    add("hw-int-4300", "4300-digit integer parses: bad_request (out of range)", req(height="1" * 4300))
    add("hw-int-neg4300", "minus sign and 4300 digits (the sign is not counted): bad_request",
        req(height="-" + "1" * 4300))
    add("hw-int-neg4301", "negative integer of 4301 digits is a ValueError in Python: silence",
        req(height="-" + "1" * 4301))
    add("hw-int-4301", "4301-digit integer is a ValueError in Python: silence", req(height="1" * 4301))
    add("hw-dup-seq", "duplicate seq: the last value wins", req(seq='1,"seq":3'))
    add("hw-dup-op", "duplicate op: the last value wins (ADVANCE, not PING)", req(op='"PING","op":"ADVANCE"'))
    add("hw-inf-v", "v Infinity parses as a float and is not 2: unsupported_protocol", req(v="Infinity"))
    add("hw-nfc-nfd-conflict", "U+00E9 and e+U+0301 are different lock values: no normalisation, so a conflict",
        [req(lock_val=s("é")), req(lock_val=s("é"))])
    add("hw-lv-astral-del-solidus", "lock_val a\\/b, an astral character and DEL as JSON escapes; the same value raw "
        "is a replay; signed as \\ud83d\\ude00 \\u007f /",
        [req(lock_val='"a\\/b\\ud83d\\ude00\\u007f"'),
         req(lock_val='"a/b' + "\U0001F600\x7f" + '"')])
    # Silence
    add("hw-sil-empty", "no bytes: silence", b"")
    add("hw-sil-newline", "a lone newline: silence", b"\n")
    add("hw-sil-invalid-utf8", "invalid UTF-8: silence", b"\xff\xfe\n")
    add("hw-sil-encoded-surrogate", "a surrogate encoded as UTF-8 (ED A0 80): invalid UTF-8, silence",
        req(lock_val='"\x00"').replace(b"\x00", b"\xed\xa0\x80"))
    add("hw-sil-non-object", "a top-level array: silence", b"[1,2]\n")
    add("hw-sil-bom", "a UTF-8 BOM before the JSON: silence", b"\xef\xbb\xbf" + req())
    add("hw-sil-trailing", "trailing data after the value: silence", req(nl=False) + b" x\n")
    add("hw-sil-ctrl-in-string", "a raw control character in a string: silence",
        req(lock_val='"a\x01b"'))
    add("hw-sil-leading-zero", "leading zero in an integer: silence", req(height="01"))
    add("hw-sil-truncated", "a truncated document: silence", req(nl=False)[:-12])
    # Reading
    add("hw-read-newline-mid", "a newline inside a valid request, under 4096 bytes: it parses whole",
        req(nl=False).replace(b",", b",\n", 2) + b"\n")
    base = req(nl=False)
    add("hw-read-chunk-boundary", "byte 4096 is a newline, junk follows in the same data: receipt, junk never read",
        base + b" " * (4095 - len(base)) + b"\n" + b"junk after the boundary")
    atcap = req(nl=False)
    add("hw-read-at-cap", "spaces then a valid request whose closing brace is byte 65536, no newline, then junk: "
        "the sixteenth read ends the loop, the junk is never read: receipt; cut at 65535 bytes it is silence",
        b" " * (65536 - len(atcap)) + atcap + b"junk")
    add("hw-read-cap", "70000 bytes with no newline: the buffer stops at 65536, does not parse: silence", b"a" * 70000)
    # Ops
    add("hw-ping", "PING is answered before the key check: out of scope", op("PING"))
    add("hw-query-bound", "QUERY with the bound key: out of scope", op("QUERY"))
    add("hw-query-other", "QUERY with another key: spoof refusal, in scope", op("QUERY", '"w2"'))
    add("hw-seed", "SEED on an unanchored witness: unknown_op", op("SEED"))
    add("hw-seed-challenge", "SEED_CHALLENGE on an unanchored witness: unknown_op", op("SEED_CHALLENGE"))
    add("hw-op-list", "op that is a list: unknown_op", req(op='["ADVANCE"]'))
    add("hw-op-missing", "no op: unknown_op", req(op=None))
    # Depth (root container = 1)
    add("hw-depth-999", "valid request with nesting depth 999: receipt", nested(999))
    add("hw-depth-1000", "valid request with nesting depth 1000, the cap: receipt", nested(1000))
    add("hw-depth-1001", "nesting depth 1001: the reference gives a receipt; Rust excludes it (D2)", nested(1001))
    add("hw-recursion-12000", "nesting depth 12000: RecursionError escapes the reference handler, silence; Rust excludes it (D2)",
        nested(12000))
    return list(VECTORS)


def render() -> str:
    return "".join(dump_vector(v) for v in build())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_handwritten.py <output.jsonl>")
    Path(sys.argv[1]).write_bytes(render().encode("utf-8"))
