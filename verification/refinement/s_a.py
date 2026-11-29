"""Executable S_A: the abstract witness of docs/research/refinement/r1-pure-witness.md (R1b).

Written from R1's equations, not from either implementation. Section numbers below are R1's.

- It imports neither the pinned runner nor the kernel, and nothing from verification/kernel_parity.
- It reuses none of their decoding or encoding code: no JSON library, no codec decoding and no
  built-in number or string conversion of request text. The UTF-8 decoder (RFC 3629), the JSON reader (RFC 8259 with the
  §1.3 refinements), the writer E (§1.5) and Ed25519 (RFC 8032 §5.1) are all written here.
- Assumptions it uses: A-SHA (hashlib.sha512 computes FIPS 180-4 SHA-512, used inside Ed25519) and
  Python's exact integer and Fraction arithmetic.

Floats. `Dec` maps a non-integer number to the round-to-nearest-even binary64 of its decimal. S_A
observes a float in one place only, Proto2 (`x = 2.0`), so it keeps the exact decimal (mantissa and power of ten)
and decides `binary64(decimal) = 2.0` exactly from the rounding interval of 2.0 (see `_is_two`):
nothing is converted to a machine float.

Stdlib only. Never run with -O.
"""
import hashlib
from fractions import Fraction

# ---------------------------------------------------------------- §1.1 abstract values

INT63 = 2 ** 63
LV_MAX = 4096
DEPTH_CAP = 1000          # §1.3 step 2: deep when a container opens while 1,000 are open
INT_DIGITS_MAX = 4300     # §1.3 step 2: an integer token with more than 4,300 digits is err
FRAME_CAP = 65536         # §1.3
CHUNK = 4096              # §1.3: M1's chunks are consecutive 4096-byte slices
HEX_LOWER = "0123456789abcdef"
RESERVED_KEY_IDS = ("True", "False", "None", "nan", "inf")

NULL = ("null",)


def J_bool(b):
    return ("bool", bool(b))


def J_int(n):
    return ("int", n)


def J_float(x):
    """x: ('dec', neg, mant, e) for the exact decimal (-1)^neg · mant · 10^e, or one of 'nan', 'inf',
    '-inf'. Dec's value is binary64 of it (overflow to ±∞); see `_is_two`."""
    return ("float", x)


def J_str(u):
    return ("str", u)


ERR = "err"
DEEP = "deep"
BOTTOM = None             # ⊥: no watermark for the key

N0 = (0, 0, -1, -1, "Nil", "")   # §1.1 the "nothing" tuple; not in V


def _ascii_letter(c):
    return "A" <= c <= "Z" or "a" <= c <= "z"


def _ascii_digit(c):
    return "0" <= c <= "9"


def key_id_conforms(k):
    """§1.1 KeyId: [A-Za-z][A-Za-z0-9_.-]{0,63}, fully, other than the five reserved spellings."""
    if not isinstance(k, str) or not 1 <= len(k) <= 64 or not _ascii_letter(k[0]):
        return False
    for c in k[1:]:
        if not (_ascii_letter(c) or _ascii_digit(c) or c in "_.-"):
            return False
    return k not in RESERVED_KEY_IDS


def utf8_len(u):
    """|utf8(u)| for a string with no surrogate code point, or None if it has one (§1.1 LV)."""
    n = 0
    for c in u:
        cp = ord(c)
        if 0xD800 <= cp <= 0xDFFF:
            return None
        n += 1 if cp < 0x80 else 2 if cp < 0x800 else 3 if cp < 0x10000 else 4
    return n


def _exact_int(x):
    return type(x) is int   # bool is a subclass of int in Python; V's integers never include it


def in_H(x):
    return _exact_int(x) and 0 <= x < INT63


def in_Rd(x):
    return _exact_int(x) and -1 <= x < INT63


def in_LV(u):
    if type(u) is not str:
        return False
    n = utf8_len(u)
    return n is not None and 1 <= n <= LV_MAX


def in_Dg(u):
    return type(u) is str and len(u) == 64 and all(c in HEX_LOWER for c in u)


def in_V(v):
    """§1.1: V = H × S × Rd × Rd × LV × Dg, fields (h, s, mr, lr, lv, d)."""
    return (isinstance(v, tuple) and len(v) == 6 and in_H(v[0]) and in_H(v[1]) and in_Rd(v[2])
            and in_Rd(v[3]) and in_LV(v[4]) and in_Dg(v[5]))


# ---------------------------------------------------------------- §1.3 the frame

def frame(stream, chunk=CHUNK):
    """§1.3 with M1's chunks: b_i = b_{i-1} · c_i; the frame is the first b_i that ends in a newline,
    has length ≥ 65,536, or is followed by EOF. The empty stream gives ε (b_0, followed by EOF)."""
    b = b""
    pos = 0
    while True:
        if pos >= len(stream):      # EOF follows b
            return b
        b = b + stream[pos:pos + chunk]
        pos += chunk
        if b.endswith(b"\n") or len(b) >= FRAME_CAP:
            return b


# ---------------------------------------------------------------- §1.3 Dec, step 1: UTF-8 (RFC 3629)

def utf8_decode(f):
    """The code points of well-formed UTF-8 (RFC 3629 §4), or None. No overlongs, no surrogates,
    nothing above U+10FFFF, no truncated sequence."""
    out = []
    i, n = 0, len(f)
    while i < n:
        b0 = f[i]
        if b0 < 0x80:
            out.append(b0)
            i += 1
            continue
        if 0xC2 <= b0 <= 0xDF:
            need, lo, hi, cp = 1, 0x80, 0xBF, b0 & 0x1F
        elif 0xE0 <= b0 <= 0xEF:
            need, cp = 2, b0 & 0x0F
            lo, hi = (0xA0, 0xBF) if b0 == 0xE0 else (0x80, 0x9F) if b0 == 0xED else (0x80, 0xBF)
        elif 0xF0 <= b0 <= 0xF4:
            need, cp = 3, b0 & 0x07
            lo, hi = (0x90, 0xBF) if b0 == 0xF0 else (0x80, 0x8F) if b0 == 0xF4 else (0x80, 0xBF)
        else:
            return None
        if i + need >= n:
            return None                      # truncated sequence
        b1 = f[i + 1]
        if not lo <= b1 <= hi:
            return None
        cp = (cp << 6) | (b1 & 0x3F)
        for j in range(2, need + 1):
            bj = f[i + j]
            if not 0x80 <= bj <= 0xBF:
                return None
            cp = (cp << 6) | (bj & 0x3F)
        out.append(cp)
        i += need + 1
    return "".join(map(chr, out))


# ---------------------------------------------------------------- §1.3 Dec, steps 2 and 3: the grammar

_WS = " \t\n\r"          # exactly U+0020, U+0009, U+000A, U+000D; U+FEFF is not whitespace
_SHORT_ESC = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_HEXVAL = {c: i for i, c in enumerate("0123456789abcdef")}
_HEXVAL.update({c: i for i, c in enumerate("0123456789ABCDEF")})


class _Err(Exception):
    pass


class _Deep(Exception):
    pass


def _digits_value(s):
    """The exact integer of a decimal digit string, by accumulation (no str-to-int conversion)."""
    n = 0
    for c in s:
        n = n * 10 + (ord(c) - 48)
    return n


def _hex4(t, i):
    if i + 4 > len(t):
        raise _Err()
    v = 0
    for c in t[i:i + 4]:
        if c not in _HEXVAL:
            raise _Err()
        v = v * 16 + _HEXVAL[c]
    return v


class _Reader:
    def __init__(self, t):
        self.t = t
        self.i = 0

    def ws(self):
        t, i = self.t, self.i
        while i < len(t) and t[i] in _WS:
            i += 1
        self.i = i

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else ""

    def string(self):
        t = self.t
        assert t[self.i] == '"'
        i = self.i + 1
        out = []
        while True:
            if i >= len(t):
                raise _Err()                 # unterminated
            c = t[i]
            if c == '"':
                self.i = i + 1
                return "".join(out)
            if c == "\\":
                if i + 1 >= len(t):
                    raise _Err()
                e = t[i + 1]
                if e in _SHORT_ESC:
                    out.append(_SHORT_ESC[e])
                    i += 2
                    continue
                if e != "u":
                    raise _Err()             # any other escape
                cp = _hex4(t, i + 2)
                i += 6
                if 0xD800 <= cp <= 0xDBFF and t[i:i + 2] == "\\u":
                    try:
                        lo = _hex4(t, i + 2)
                    except _Err:
                        lo = None
                    if lo is not None and 0xDC00 <= lo <= 0xDFFF:
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                        i += 6
                out.append(chr(cp))          # every other \uXXXX keeps XXXX: lone surrogates stay
                continue
            if ord(c) < 0x20:
                raise _Err()                 # raw U+0000..U+001F
            out.append(c)
            i += 1

    def number(self):
        t, i = self.t, self.i
        neg = False
        if t[i] == "-":
            neg = True
            i += 1
            if t.startswith("Infinity", i):
                self.i = i + 8
                return J_float("-inf")
        if i >= len(t) or not _ascii_digit(t[i]):
            raise _Err()
        if t[i] == "0":
            int_digits = "0"
            i += 1
        else:
            j = i
            while j < len(t) and _ascii_digit(t[j]):
                j += 1
            int_digits = t[i:j]
            i = j
        frac = ""
        exp = None
        if i < len(t) and t[i] == "." and i + 1 < len(t) and _ascii_digit(t[i + 1]):
            j = i + 1
            while j < len(t) and _ascii_digit(t[j]):
                j += 1
            frac = t[i + 1:j]
            i = j
        if i < len(t) and t[i] in "eE":
            j = i + 1
            esign = 1
            if j < len(t) and t[j] in "+-":
                esign = -1 if t[j] == "-" else 1
                j += 1
            if j < len(t) and _ascii_digit(t[j]):
                k = j
                while k < len(t) and _ascii_digit(t[k]):
                    k += 1
                exp = esign * _digits_value(t[j:k])
                i = k
            # an 'e' without digits is not part of the number; what follows is then outside the grammar
        self.i = i
        if not frac and exp is None:
            if len(int_digits) > INT_DIGITS_MAX:
                raise _Err()
            n = _digits_value(int_digits)
            return J_int(-n if neg else n)   # -0 is int 0
        mant = _digits_value(int_digits + frac)
        return J_float(("dec", neg, mant, (exp or 0) - len(frac)))   # the exact decimal mant · 10^e

    def literal(self):
        t, i = self.t, self.i
        for word, val in (("null", NULL), ("true", J_bool(True)), ("false", J_bool(False)),
                          ("NaN", J_float("nan")), ("Infinity", J_float("inf"))):
            if t.startswith(word, i):
                self.i = i + len(word)
                return val
        raise _Err()

    def scalar(self):
        c = self.peek()
        if c == '"':
            return J_str(self.string())
        if c == "-" or _ascii_digit(c):
            return self.number()
        return self.literal()

    def value_or_open(self, stack):
        """At a value position: a scalar, or a newly opened container (pushed). Returns
        (True, scalar) or (False, None)."""
        c = self.peek()
        if c in ("[", "{"):
            if len(stack) >= DEPTH_CAP:
                raise _Deep()            # opening a container while 1,000 are open
            self.i += 1
            stack.append(["arr", []] if c == "[" else ["obj", {}, None])
            return False, None
        return True, self.scalar()

    def document(self):
        """Left-to-right scan with an explicit stack of open containers (root container = depth 1).
        Each stack entry is ['arr', items] or ['obj', members, pending_name]."""
        stack = []
        self.ws()
        done, value = self.value_or_open(stack)
        fresh = not done                 # True right after a container opened: it may close at once
        while not done:
            top = stack[-1]
            self.ws()
            c = self.peek()
            closer = "]" if top[0] == "arr" else "}"
            if fresh and c == closer:
                self.i += 1
                completed = True
            elif fresh:
                completed = False        # first member or element follows
            elif c == ",":
                self.i += 1
                self.ws()
                completed = False
            elif c == closer:
                self.i += 1
                completed = True
            else:
                raise _Err()
            if completed:
                stack.pop()
                value = ("arr", tuple(top[1])) if top[0] == "arr" else ("obj", top[1])
            else:
                if top[0] == "obj":
                    if self.peek() != '"':
                        raise _Err()     # names are strings
                    top[2] = self.string()
                    self.ws()
                    if self.peek() != ":":
                        raise _Err()
                    self.i += 1
                    self.ws()
                is_scalar, value = self.value_or_open(stack)
                if not is_scalar:
                    fresh = True
                    continue
            # a value is complete: attach it to its container, or it is the top-level value
            fresh = False
            if not stack:
                done = True
                break
            parent = stack[-1]
            if parent[0] == "arr":
                parent[1].append(value)
            else:
                parent[1][parent[2]] = value     # a duplicate name keeps its last value
        self.ws()
        if self.i != len(self.t):
            raise _Err()                 # anything but whitespace after the top-level value
        return value


def dec(f):
    """§1.3 Dec : Bytes → 𝒥 ∪ {err, deep}."""
    t = utf8_decode(f)
    if t is None:
        return ERR
    try:
        return _Reader(t).document()
    except _Deep:
        return DEEP
    except _Err:
        return ERR


def get(J, name):
    """J.n for an object J: m(n), or None for absent."""
    return J[1].get(name)


def is_str(j, u=None):
    return j is not None and j[0] == "str" and (u is None or j[1] == u)


# ---------------------------------------------------------------- §1.4 T_A

_TWO_LO = Fraction(2) - Fraction(1, 2 ** 53)   # half-way to the binary64 below 2.0 (2 - 2^-52)
_TWO_HI = Fraction(2) + Fraction(1, 2 ** 52)   # half-way to the binary64 above 2.0 (2 + 2^-51)


def _is_two(x):
    """binary64(x) = 2.0 under round-to-nearest-even, for the exact decimal x. 2.0's significand is
    even, so both ties round to it: x rounds to 2.0 iff it lies in [2 - 2^-53, 2 + 2^-52]. A decimal
    outside [0.1, 100) is decided by its digit count alone, so no huge power is built."""
    if not (isinstance(x, tuple) and x[0] == "dec"):
        return False                         # NaN, ±∞
    _, neg, mant, e = x
    if neg or mant == 0:
        return False
    nd = len(E_int(mant))
    if e + nd - 1 > 1 or e + nd < 0:         # x ≥ 100 or x < 0.1
        return False
    q = Fraction(mant) * (Fraction(10) ** e)
    return _TWO_LO <= q <= _TWO_HI


def proto2(J):
    """Proto2(J): J.v = int 2, or J.v = float x with x = 2.0."""
    v = get(J, "v")
    if v is None:
        return False
    return (v[0] == "int" and v[1] == 2) or (v[0] == "float" and _is_two(v[1]))


def rho(J):
    """ρ(J) = (J.height, J.seq, J.max_round, J.lock_round, J.lock_val, J.op_digest), or None if some
    field is missing, has another type, or lies outside its set in V (¬Storable, G5.2)."""
    names = ("height", "seq", "max_round", "lock_round", "lock_val", "op_digest")
    vals = [get(J, n) for n in names]
    if any(v is None for v in vals):
        return None
    if any(v[0] != "int" for v in vals[:4]) or any(v[0] != "str" for v in vals[4:]):
        return None
    r = tuple(v[1] for v in vals)
    return r if in_V(r) else None


def store_rule(v, r):
    """G5.3: the branch W1, N1, P1, N2 or W2 for the stored v ∈ V ∪ {⊥} and the request r ∈ V."""
    if v is BOTTOM:
        return "W1"
    if r[0] < v[0] or r[1] < v[1]:
        return "N1"
    if (r[0], r[1]) == (v[0], v[1]):
        return "P1" if r == v else "N2"
    return "W2"


class Config:
    """κ = (W, s, Π) restricted to what one step needs: the witness ID and the 32-byte seed."""

    def __init__(self, witness_id, seed):
        self.W = witness_id
        self.seed = bytes(seed)


def in_domain(X, k, J, cfg):
    """R1's input domain for one step, over the already-decoded request J = Dec(f).

    Returns None inside the domain, else the reason. dom(T_A) is k = ⊥ or Dec(f) ≠ deep (§1.4, D1);
    R1 also assumes C1 (the bound key conforms), C2 (a 32-byte seed) and D3 (the stored values lie
    in V)."""
    if len(cfg.seed) != 32:
        return "C2: seed is not 32 bytes"
    if k is BOTTOM:
        return None
    if not key_id_conforms(k):
        return "C1: bound key does not conform"
    v = X.get(k, BOTTOM)
    if v is not BOTTOM and not in_V(v):
        return "D3: stored watermark not in V"
    if J == DEEP:
        return "D1: scan depth > 1000 (decision D2)"
    return None


def T_A(X, k, f):
    """§1.4. Returns (X', guard, obs) with obs one of ('silence',), ('unauth',), ('ping',),
    ('refusal', e) or ('receipt', k, u). X maps KeyId → V; an absent key is ⊥."""
    if k is BOTTOM:
        return X, "G0", ("unauth",)
    if f == b"":
        return X, "G1", ("silence",)
    J = dec(f)
    if J == DEEP:
        raise ValueError("outside dom(T_A): Dec(f) = deep")
    if J == ERR or J[0] != "obj":
        return X, "G2", ("silence",)
    op = get(J, "op")
    if is_str(op, "PING"):
        return X, "G3", ("ping",)
    if not is_str(get(J, "key_id"), k):
        return X, "G4", ("refusal", "cross_validator_spoof_refused")
    if is_str(op, "ADVANCE"):
        if not proto2(J):
            return X, "G5.1", ("refusal", "unsupported_protocol")
        r = rho(J)
        if r is None:
            return X, "G5.2", ("refusal", "bad_request")
        v = X.get(k, BOTTOM)
        branch = store_rule(v, r)
        if branch in ("W1", "W2"):
            X2 = dict(X)
            X2[k] = r
            return X2, branch, ("receipt", k, r)
        if branch == "N1":
            return X, branch, ("refusal", "monotonic_regression")
        if branch == "N2":
            return X, branch, ("refusal", "conflicting_equal_sequence_advance")
        return X, branch, ("receipt", k, v)            # P1
    if is_str(op, "QUERY"):
        v = X.get(k, BOTTOM)
        return X, "G6", ("receipt", k, N0 if v is BOTTOM else v)
    return X, "G7", ("refusal", "unknown_op")


# ---------------------------------------------------------------- §1.5 the encoders

def E_int(n):
    """Shortest decimal, with '-' for a negative number (no int-to-str conversion)."""
    if n == 0:
        return "0"
    neg, n = n < 0, abs(n)
    ds = []
    while n:
        n, r = divmod(n, 10)
        ds.append(chr(48 + r))
    return ("-" if neg else "") + "".join(reversed(ds))


_ESC = {0x22: '\\"', 0x5C: "\\\\", 0x0A: "\\n", 0x0D: "\\r", 0x09: "\\t", 0x08: "\\b", 0x0C: "\\f"}


def _u4(x):
    return "\\u" + "".join(HEX_LOWER[(x >> s) & 0xF] for s in (12, 8, 4, 0))


def E_str(u):
    """§1.5 esc, code point by code point (the JSON string grammar of RFC 8259 §7, ASCII-only)."""
    out = ['"']
    for ch in u:
        c = ord(ch)
        if c in _ESC:
            out.append(_ESC[c])
        elif 0x20 <= c <= 0x7E:
            out.append(ch)
        elif c <= 0xFFFF:
            out.append(_u4(c))                # surrogates included
        else:
            c2 = c - 0x10000
            out.append(_u4(0xD800 + (c2 >> 10)) + _u4(0xDC00 + (c2 & 0x3FF)))
    out.append('"')
    return "".join(out)


def E(x):
    if x is True:
        return "true"
    if x is False:
        return "false"
    if type(x) is int:
        return E_int(x)
    if type(x) is str:
        return E_str(x)
    raise TypeError("E is defined here for bool, int and str only: %r" % (x,))


def _code_point_key(name):
    return [ord(c) for c in name]


def canonical_object(pairs):
    """Compact object, keys sorted by code point, separators ',' and ':' (no spaces)."""
    items = sorted(pairs, key=lambda kv: _code_point_key(kv[0]))
    return "{" + ",".join(E_str(n) + ":" + val for n, val in items) + "}"


def signed_body(W, k, u):
    """§1.5 B(k, u): the nine fields, sorted keys, compact. Returns bytes (all ASCII)."""
    h, s, mr, lr, lv, d = u
    text = canonical_object([("v", "2"), ("w", E(W)), ("k", E(k)), ("h", E(h)), ("seq", E(s)),
                             ("mr", E(mr)), ("lr", E(lr)), ("lv", E(lv)), ("d", E(d))])
    return text.encode("ascii")


def response_line(W, k, u, sig):
    """§1.5 L(k, u): insertion order, separators ', ' and ': ', one line."""
    h, s, mr, lr, lv, d = u
    fields = [("ok", "true"), ("v", "2"), ("witness_id", E(W)), ("key_id", E(k)), ("height", E(h)),
              ("max_seq", E(s)), ("max_round", E(mr)), ("lock_round", E(lr)), ("lock_val", E(lv)),
              ("op_digest", E(d)), ("sig_hex", '"' + "".join(HEX_LOWER[b >> 4] + HEX_LOWER[b & 15] for b in sig) + '"')]
    return ("{" + ", ".join(E_str(n) + ": " + val for n, val in fields) + "}\n").encode("ascii")


UNAUTH_LINE = b'{"ok":false,"error":"unauthorized_client_pin"}\n'


def ping_line(W):
    return ('{"ok": true, "witness_id": ' + E(W) + ', "tls": "TLSv1.3"}\n').encode("ascii")


def refusal_line(e):
    return ('{"ok": false, "error": ' + E(e) + "}\n").encode("ascii")


# ---------------------------------------------------------------- Ed25519, RFC 8032 §5.1

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _padd(A, B):
    """§5.1.4 addition in extended coordinates (complete for a = -1)."""
    X1, Y1, Z1, T1 = A
    X2, Y2, Z2, T2 = B
    a = (Y1 - X1) * (Y2 - X2) % _P
    b = (Y1 + X1) * (Y2 + X2) % _P
    c = T1 * 2 * _D * T2 % _P
    d = Z1 * 2 * Z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


_ZERO = (0, 1, 1, 0)


def _recover_x(y, sign):
    """§5.1.3 decoding, steps 2 to 4."""
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _recover_x(_BY, 0)
_BASE = (_BX, _BY, 1, _BX * _BY % _P)
_BASE_TABLE = []
_pt = _BASE
for _ in range(256):
    _BASE_TABLE.append(_pt)
    _pt = _padd(_pt, _pt)
del _pt


def _mul_base(s):
    Q = _ZERO
    i = 0
    while s:
        if s & 1:
            Q = _padd(Q, _BASE_TABLE[i])
        s >>= 1
        i += 1
    return Q


def _mul(s, P):
    Q = _ZERO
    while s:
        if s & 1:
            Q = _padd(Q, P)
        P = _padd(P, P)
        s >>= 1
    return Q


def _encode_point(P):
    X, Y, Z, _T = P
    zi = pow(Z, _P - 2, _P)
    x, y = X * zi % _P, Y * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode_point(b):
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _point_eq(A, B):
    X1, Y1, Z1, _ = A
    X2, Y2, Z2, _ = B
    return (X1 * Z2 - X2 * Z1) % _P == 0 and (Y1 * Z2 - Y2 * Z1) % _P == 0


def _sha512_int(b):
    return int.from_bytes(hashlib.sha512(b).digest(), "little")


def _expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


_PK_CACHE = {}


def public_key(seed):
    """§5.1.5."""
    pk = _PK_CACHE.get(seed)
    if pk is None:
        a, _ = _expand(seed)
        pk = _PK_CACHE[seed] = _encode_point(_mul_base(a))
    return pk


def ed25519_sign(seed, msg):
    """§5.1.6 PureEd25519 (no context, no prehash)."""
    a, prefix = _expand(seed)
    A = public_key(seed)
    r = _sha512_int(prefix + msg) % _L
    R = _encode_point(_mul_base(r))
    k = _sha512_int(R + A + msg) % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def ed25519_verify(pk, msg, sig):
    """§5.1.7, with the cofactorless check [S]B = R + [k]A (which the RFC permits)."""
    if len(sig) != 64 or len(pk) != 32:
        return False
    A = _decode_point(pk)
    R = _decode_point(sig[:32])
    if A is None or R is None:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _L:
        return False
    k = _sha512_int(sig[:32] + pk + msg) % _L
    return _point_eq(_mul_base(S), _padd(R, _mul(k, A)))


_SIG_CACHE = {}


def sigma(seed, body):
    """σ(k, u) = Ed25519.Sign_s(B(k, u)) (§1.5), memoised on (s, B)."""
    key = (seed, body)
    s = _SIG_CACHE.get(key)
    if s is None:
        s = _SIG_CACHE[key] = ed25519_sign(seed, body)
    return s


# ---------------------------------------------------------------- §1.9 O_semantic and β

def authorization(k, guard):
    """The authorisation component: the bound key and the outcome of the key binding (G4)."""
    if k is BOTTOM:
        return (None, "unauth")
    if guard in ("G1", "G2", "G3"):
        return (k, "not reached")
    if guard == "G4":
        return (k, "refused")
    return (k, "bound")


def semantic(cfg, k, guard, obs, post):
    """O_semantic of an S_A step: (authorisation, decision, durable state for k, signed evidence),
    plus the emitted line L (R1.7 argues its byte equality too)."""
    kind = obs[0]
    if kind == "refusal":
        decision, evidence, line = ("refusal", obs[1]), None, refusal_line(obs[1])
    elif kind == "receipt":
        u = obs[2]
        body = signed_body(cfg.W, obs[1], u)
        sig = sigma(cfg.seed, body)
        decision, evidence, line = ("receipt",), (body, sig), response_line(cfg.W, obs[1], u, sig)
    elif kind == "ping":
        decision, evidence, line = ("ping",), None, ping_line(cfg.W)
    elif kind == "unauth":
        decision, evidence, line = ("unauth",), None, UNAUTH_LINE
    else:
        decision, evidence, line = ("silence",), None, None
    return {"authorization": authorization(k, guard), "decision": decision, "state": post,
            "evidence": evidence, "line": line}


def _class_of_refusal(e):
    return "refused" if e == "cross_validator_spoof_refused" else "bound"


def _impl_authorization(k, decision):
    if decision[0] == "refusal":
        return (k, _class_of_refusal(decision[1]))
    if decision[0] in ("ping", "silence"):
        return (k, "not reached")
    return (k, "bound")


def watermark_tuple(w):
    """α of one stored row given as a field map, or ⊥ for None. Values are kept with their types."""
    if w is None:
        return BOTTOM
    return (w["height"], w["max_seq"], w["max_round"], w["lock_round"], w["lock_val"], w["op_digest"])


def _hexbytes(h):
    if not isinstance(h, str) or len(h) % 2 or any(c not in HEX_LOWER for c in h):
        return ("bad-hex", h)
    return bytes(_HEXVAL[h[i]] * 16 + _HEXVAL[h[i + 1]] for i in range(0, len(h), 2))


def beta(k, decision, post, body, sig_hex, line):
    """β onto O_semantic for an implementation's step, from its decision class and code, its post-state
    for the bound key, and for a receipt the body and signature the signer saw, and the line sent."""
    sig = None if sig_hex is None else _hexbytes(sig_hex)
    evidence = (body, sig) if decision[0] == "receipt" else None
    return {"authorization": _impl_authorization(k, decision), "decision": decision,
            "state": watermark_tuple(post), "evidence": evidence, "line": line}


def decision_of_python(obs):
    """The decision class from M1's reference-adapter observation (R1 §2.2's Python column)."""
    if obs["branch"] == "ping":
        return ("ping",)
    if obs["branch"] == "query":
        return ("receipt",)
    if obs["outcome"] == "silence":
        return ("silence",)
    if obs["outcome"] == "refusal":
        return ("refusal", obs["error"])
    if obs["outcome"] == "receipt":
        return ("receipt",)
    return ("unknown", obs["outcome"])


def decision_of_rust(obs):
    """R1 §2.2's Rust M1 column. OutOfScope (PING, QUERY) is not projected; Excluded is outside dom."""
    o = obs["outcome"]
    if o == "out_of_scope":
        return None
    if o == "excluded":
        return ("excluded", obs.get("error"))
    if o == "refusal":
        return ("refusal", obs["error"])
    if o in ("silence", "receipt"):
        return (o,)
    return ("unknown", o)
