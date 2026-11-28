"""Comparator (spec 5.5): the six observation fields, byte for byte. Stdlib only."""
import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from vectors import dump_vector, json_depth, request_bytes

REPO = Path(__file__).resolve().parents[2]
FIELDS = ("outcome", "error", "watermark_after", "signed_body_b64", "sig_hex", "response_line_b64")
DEPTH_CAP = 1000


class CompareError(ValueError):
    pass


def canonical(x) -> str:
    """One spelling per JSON value, so a comparison is of bytes, not of Python equality
    (where 1 == True == 1.0)."""
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def read_buffer(data: bytes) -> bytes:
    """What the reference handler holds: 4096-byte reads until the buffer ends with a newline
    or holds at least 65,536 bytes (spec 5.1 step 1)."""
    buf, pos = b"", 0
    while pos < len(data) and not buf.endswith(b"\n") and len(buf) < 65536:
        buf += data[pos:pos + 4096]
        pos += 4096
    return buf


@dataclass
class Report:
    compared: int = 0
    out_of_scope: int = 0
    excluded: list = field(default_factory=list)
    bad_exclusions: list = field(default_factory=list)
    disagreements: list = field(default_factory=list)


def rust_binary() -> Path:
    env = os.environ.get("KERNEL_DIFF_BIN")
    p = Path(env) if env else REPO / "kernel" / "target" / "release" / "woven-diff"
    if not p.is_file():
        raise AssertionError("build with: cargo build --locked --release --manifest-path kernel/Cargo.toml")
    return p


def run_rust(binary: Path, vectors_path: Path) -> list:
    r = subprocess.run([str(binary), str(vectors_path)], capture_output=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"{binary} exited {r.returncode}: {r.stderr.decode('utf-8', 'replace')}")
    out = []
    for n, line in enumerate(r.stdout.decode("utf-8", "replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError as e:
            raise RuntimeError(f"{binary} exited 0 but output line {n} is not JSON ({e}): {line[:200]!r}") from None
    return out


def _index(obs, side):
    out = {}
    for o in obs:
        key = (o["id"], o["step"])
        if key in out:
            raise CompareError(f"{side}: duplicate observation for {key}")
        out[key] = o
    return out


def compare(py_obs, rs_obs, vectors_by_id) -> Report:
    if not vectors_by_id:
        raise CompareError("no vectors: an empty comparison proves nothing")
    rep = Report()
    py, rs = _index(py_obs, "python"), _index(rs_obs, "rust")
    expected = [(vid, i) for vid, v in vectors_by_id.items() for i in range(len(v["steps"]))]
    expected_set = set(expected)
    extra = [k for k in list(py) + list(rs) if k not in expected_set]
    for key in dict.fromkeys(extra):
        rep.disagreements.append({"id": key[0], "step": key[1], "field": "unexpected",
                                  "python": py.get(key), "rust": rs.get(key)})
    for key in expected:
        vid, step = key
        p, r = py.get(key), rs.get(key)
        if p is None or r is None:
            rep.disagreements.append({"id": vid, "step": step, "field": "missing",
                                      "python": p, "rust": r})
            continue
        if r["outcome"] == "excluded":
            req = read_buffer(request_bytes(vectors_by_id[vid]["steps"][step]))
            rec = {"id": vid, "step": step, "python": p, "rust": r}
            # Limit: json_depth counts brackets over the whole read buffer, including bytes after a
            # JSON syntax error that the reference's parser never reaches, so a buffer with an early
            # syntax error and deep brackets later would count as over the cap. Not reachable today:
            # the generator stays at or below depth 1,000 and DepthTest pins exactly 2 exclusions.
            ok = r.get("error") == "depth_cap" and json_depth(req) > DEPTH_CAP
            (rep.excluded if ok else rep.bad_exclusions).append(rec)
            continue
        oos = (p["outcome"] == "out_of_scope", r["outcome"] == "out_of_scope")
        if all(oos):
            rep.out_of_scope += 1
            continue
        if any(oos):
            rep.disagreements.append({"id": vid, "step": step, "field": "outcome",
                                      "python": p["outcome"], "rust": r["outcome"]})
            continue
        rep.compared += 1
        for f in FIELDS:
            if f not in p or f not in r or canonical(p[f]) != canonical(r[f]):
                rep.disagreements.append({"id": vid, "step": step, "field": f,
                                          "python": p.get(f, "<absent>"), "rust": r.get(f, "<absent>")})
    return rep


def format_failure(d, vector) -> str:
    prov = vector.get("provenance", {})
    return "\n".join([
        f"DISAGREEMENT {d['id']} step {d['step']} field {d.get('field', 'exclusion')}",
        f"  python: {d.get('python')!r}",
        f"  rust:   {d.get('rust')!r}",
        f"  source: {vector.get('source')}  mutator_seed: {prov.get('mutator_seed')}",
        f"  provenance: {json.dumps(prov, sort_keys=True)}",
        f"  vector: {dump_vector(vector).rstrip()}",
    ])
