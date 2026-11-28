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
    return [json.loads(line) for line in r.stdout.decode("utf-8").splitlines() if line.strip()]


def _index(obs):
    return {(o["id"], o["step"]): o for o in obs}


def compare(py_obs, rs_obs, vectors_by_id) -> Report:
    rep = Report()
    py, rs = _index(py_obs), _index(rs_obs)
    keys = list(py) + [k for k in rs if k not in py]
    for key in keys:
        vid, step = key
        p, r = py.get(key), rs.get(key)
        if p is None or r is None:
            rep.disagreements.append({"id": vid, "step": step, "field": "missing",
                                      "python": p, "rust": r})
            continue
        if r["outcome"] == "excluded":
            req = request_bytes(vectors_by_id[vid]["steps"][step])
            rec = {"id": vid, "step": step, "python": p, "rust": r}
            (rep.excluded if json_depth(req) > DEPTH_CAP else rep.bad_exclusions).append(rec)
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
            if p.get(f) != r.get(f):
                rep.disagreements.append({"id": vid, "step": step, "field": f,
                                          "python": p.get(f), "rust": r.get(f)})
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
