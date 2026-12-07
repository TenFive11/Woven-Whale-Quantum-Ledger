"""Witness receipts: symbolic sets for the search, and a domain-bound preimage with real Ed25519.

Symbolic part. A receipt is (witness, domain, generation, policy, seq, op). The signer of the model
expects (DOMAIN, GENERATION, POLICY, op.seq, op) from distinct witnesses of ROSTER, at least
THRESHOLD of them. Each bad set holds two good receipts and one defect, so that exactly one omitted
check lets it through; SHORT holds two good receipts only.

Real part. `preimage` is a research construction, not an adopted wire format: a tag, then each
field of ReceiptFields in order, text as a 2-byte big-endian length and UTF-8 (1 to 65535 bytes),
digests as exactly 32 bytes, integers as 8 bytes big-endian (0 to 2**64 - 1, bool refused). The
encoding is prefix-free field by field, so it is injective, and `decode` inverts it exactly.
Signatures are made with the repository's RFC 8032 test signer and checked with the strict
reference (verification/ed25519_strict/spec.py, WOVEN-ED25519-STRICT-1).
"""

from __future__ import annotations

from typing import Dict, List, NamedTuple, Tuple

from ed25519_strict import corpus, spec

# ----------------------------------------------------------------------------- symbolic receipts

DOMAIN = "deployment-A"
FOREIGN_DOMAIN = "deployment-B"
GENERATION = 1
POLICY = "WOVEN-ED25519-STRICT-1"
OTHER_POLICY = "WOVEN-ED25519-LEGACY-0"
ROSTER = ("w1", "w2", "w3", "w4")
UNPINNED = "w9"
THRESHOLD = 3


class Receipt(NamedTuple):
    witness: str
    domain: str
    generation: int
    policy: str
    seq: int
    op: Tuple


GOOD_SETS = ("VALID3", "VALID4")
BAD_SETS = ("SHORT", "DUPLICATE_WITNESS", "UNPINNED_WITNESS", "FOREIGN_DOMAIN",
            "WRONG_OPERATION", "WRONG_SEQUENCE", "WRONG_GENERATION", "WRONG_POLICY")
ALL_SETS = GOOD_SETS + BAD_SETS


def other_op(op: Tuple) -> Tuple:
    """A different operation at the same sequence number (a conflicting request at that seq)."""
    seq, phase, r, v, vr = op
    return (seq, phase, r, "OTHER" if v != "OTHER" else "OTHER2", vr)


def receipt_set(kind: str, op: Tuple) -> Tuple[Receipt, ...]:
    seq = op[0]

    def good(w: str) -> Receipt:
        return Receipt(w, DOMAIN, GENERATION, POLICY, seq, op)

    two = (good("w1"), good("w2"))
    sets: Dict[str, Tuple[Receipt, ...]] = {
        "VALID3": two + (good("w3"),),
        "VALID4": two + (good("w3"), good("w4")),
        "SHORT": two,
        "DUPLICATE_WITNESS": two + (good("w2"),),
        "UNPINNED_WITNESS": two + (good(UNPINNED),),
        "FOREIGN_DOMAIN": two + (good("w3")._replace(domain=FOREIGN_DOMAIN),),
        "WRONG_OPERATION": two + (good("w3")._replace(op=other_op(op)),),
        "WRONG_SEQUENCE": two + (good("w3")._replace(seq=seq + 1),),
        "WRONG_GENERATION": two + (good("w3")._replace(generation=GENERATION + 1),),
        "WRONG_POLICY": two + (good("w3")._replace(policy=OTHER_POLICY),),
    }
    if kind not in sets:
        raise ValueError(f"unknown receipt set {kind!r}")
    return sets[kind]


# ----------------------------------------------------------------------------- domain-bound preimage

TAG = b"woven-research/m4/witness-receipt/v0\x00"


class ReceiptFields(NamedTuple):
    deployment_domain: str
    genesis_roster_digest: bytes
    validator_id: str
    witness_id: str
    generation: int
    sig_policy: str
    height: int
    seq: int
    op_digest: bytes


_KINDS = {
    "deployment_domain": "text",
    "genesis_roster_digest": "digest",
    "validator_id": "text",
    "witness_id": "text",
    "generation": "u64",
    "sig_policy": "text",
    "height": "u64",
    "seq": "u64",
    "op_digest": "digest",
}

SAMPLE_VALUES: Dict[str, List[object]] = {
    "deployment_domain": ["a", "ab", "a\x00b", "deployment-é", "woven-research/deployment-B"],
    "genesis_roster_digest": [bytes(32), bytes([1]) + bytes(31), bytes(31) + bytes([1]), b"\xff" * 32],
    "validator_id": ["v", "v1", "v10", "w1"],
    "witness_id": ["w", "w1", "w10", "v1"],
    "generation": [0, 1, 256, 2 ** 64 - 1],
    "sig_policy": ["WOVEN-ED25519-STRICT-1", "WOVEN-ED25519-LEGACY-0", "S"],
    "height": [0, 1, 2 ** 32, 2 ** 64 - 1],
    "seq": [0, 1, 255, 2 ** 64 - 1],
    "op_digest": [bytes(32), b"\x01" * 32, bytes(31) + b"\x02"],
}


def _encode(name: str, value: object) -> bytes:
    kind = _KINDS[name]
    if kind == "text":
        if not isinstance(value, str):
            raise ValueError(f"{name}: not text")
        raw = value.encode("utf-8")
        if not 1 <= len(raw) <= 0xFFFF:
            raise ValueError(f"{name}: length {len(raw)} outside 1..65535")
        return len(raw).to_bytes(2, "big") + raw
    if kind == "digest":
        if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
            raise ValueError(f"{name}: not 32 bytes")
        return bytes(value)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2 ** 64:
        raise ValueError(f"{name}: not an integer in 0..2**64-1")
    return value.to_bytes(8, "big")


def preimage(fields: ReceiptFields) -> bytes:
    if not isinstance(fields, ReceiptFields):
        raise ValueError("not ReceiptFields")
    return TAG + b"".join(_encode(name, getattr(fields, name)) for name in ReceiptFields._fields)


def decode(data: bytes) -> ReceiptFields:
    """Exact inverse of `preimage`; raises ValueError on any other byte string."""
    if not isinstance(data, (bytes, bytearray)) or not bytes(data).startswith(TAG):
        raise ValueError("tag")
    data = bytes(data)
    pos = len(TAG)
    out: List[object] = []
    for name in ReceiptFields._fields:
        kind = _KINDS[name]
        if kind == "text":
            if pos + 2 > len(data):
                raise ValueError(f"{name}: truncated length")
            n = int.from_bytes(data[pos:pos + 2], "big")
            pos += 2
            if n == 0 or pos + n > len(data):
                raise ValueError(f"{name}: bad length")
            try:
                out.append(data[pos:pos + n].decode("utf-8", errors="strict"))
            except UnicodeDecodeError as exc:
                raise ValueError(f"{name}: not UTF-8") from exc
            pos += n
        else:
            n = 32 if kind == "digest" else 8
            if pos + n > len(data):
                raise ValueError(f"{name}: truncated")
            chunk = data[pos:pos + n]
            out.append(chunk if kind == "digest" else int.from_bytes(chunk, "big"))
            pos += n
    if pos != len(data):
        raise ValueError("trailing bytes")
    fields = ReceiptFields(*out)
    if preimage(fields) != data:
        raise ValueError("not canonical")
    return fields


def issue(seed: bytes, fields: ReceiptFields) -> bytes:
    """A witness receipt: an RFC 8032 signature over the preimage (test signer)."""
    return corpus.sign(seed, preimage(fields))


def check(public_key: bytes, fields: ReceiptFields, sig: bytes) -> Tuple[bool, str]:
    """The strict verdict for a receipt claimed for exactly these fields."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        return False, "KEY_LENGTH"
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
        return False, "SIG_LENGTH"
    try:
        msg = preimage(fields)
    except ValueError:
        return False, "FIELDS"
    return spec.verify_spec(bytes(public_key), msg, bytes(sig))
