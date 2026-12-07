#!/usr/bin/env python3
"""The M3 policy node (M3-INT-04 and M3-INT-06): a research wrapper over the pinned P5 runner.
Every Ed25519 verification is routed by its certified context. Owner rulings of 2026-12-06,
decisions 3 and 4 (option b).

    python3 -I policy_node.py --role validator|witness --cfg <runner cfg.json> --sidecar <sidecar.json>
                              --bin <woven-strict-diff> --log <verdicts.jsonl> --registry-state <high-water.json>
                              [--identity-r] [--mutation NAME] [--registry-mutation NAME]

The runner (verification/run_p5_multiheight_testnet.py) is loaded through the pinned loader
(witness_m2/rig.py, sha256 checked) and never edited. Its wire bytes and its Roster are unchanged.
The certified material is a sidecar (certified.py) over `pinned_rosters`.

## Routing

The runner verifies every signature through one module function, `ed25519_verify_any`, called at
runner lines 819, 1829 and 2063. This node replaces that function with a GATE:
- A call without a context set by one of the three wrappers below is refused (NO_CONTEXT). There is
  no permissive fallback.
- The key must be one the context authorizes.
- The policy is the context's. STRICT-1 is the canonical Rust boundary
  (`woven-strict-diff --production`); LEGACY-0 is the runner's own verifier.

The three wrappers set the context:
- **consensus:** `Ed25519Keyring.verify_hex`. This covers votes, proposals, quorum certificates on
  both axes, commit certificates, lock certificates and recovery re-verification.
  - The context is the epoch named inside the signed VOTE or PROPOSAL body, never a caller's claim.
  - The signer must be a member of that epoch's certified roster, and the signed body's
    signer/proposer field and domain must match.
  - The key is the certified key, which must equal the keyring's.
  - The policy is that epoch's certified `sig_policy`.
- **witness:** `parse_witness_reply` (receipts).
  - The endpoint must be exactly a record of the validator's signed, digest-pinned
    WitnessClusterManifest.
  - The key is the manifest's, and the policy is the manifest's.
  - Any mismatch in the running process quarantines the witness path: every later receipt is
    refused (DG-Q, fail closed).
  - A reply's own content never selects the policy.
- **seed:** `verify_seed_answers`, in the witness process.
  - The peer set must equal the witness's signed, digest-pinned SeedServiceConfig.
  - The keys are the other peers', and the policy is the config's.
  - A mismatch quarantines the seed service.

At startup, before the runner runs, the node checks:
- the certified chain (bootstrap, genesis, epoch changes) against the cfg's `genesis_epoch` and
  `pinned_rosters`, and the keyring against the certified keys;
- the manifest against the cfg's `witness_endpoints` (validator);
- the seed config against the peers file and the witness's own key (anchored witness);
- the key-policy registry (key_registry.py; owner's final M3 ruling, decision 2, option (i)): the
  pinned manifest or seed config must be its subject's current admission, no key of it retired,
  every key bound to that one policy for good, and the registry no older than the pinned head
  (`trust.registry_head`) or the node's high-water mark (`--registry-state`), nor a fork of
  either. A node with a configuration and no registry, or no state path, does not start.
  The admission is looked up in the node's authenticated registration domain only (M3-AUTH-DOMAIN):
  a validator's is its certified chain's domain; an anchored witness's is pinned in
  `trust.domain` (null for a witness without an anchor). A key bound in another domain is refused
  by the registry itself (DOMAIN_REBIND).

A failure exits with status 3 and the code. The runner is never started.

## Mutations

`--mutation` plants one bypass, for the negative controls only (MUTATIONS). Each is detected by
verification/test_ed25519_strict_policy_node.py. `--registry-mutation` plants one of
key_registry.MUTATIONS, each detected by verification/test_ed25519_strict_key_registry.py.

## Logging

Every gate call is logged as a JSON line:
- `boundary`, `policy`, `verifier`, `ok`, `reason`, `epoch`, `vid`, `memo`;
- `stack`, the runner frames above the call;
- `k`, the sha256 of the input;
- the input itself (`pub`, `msg`, `sig` hex) on its first appearance.

Refusals and quarantines are logged as `event` rows.

Research only. Stdlib only, with this repository's ed25519_strict and witness_m2 modules. Never run
with -O.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Tuple

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
if str(HERE.parent) not in sys.path:
    sys.path.insert(0, str(HERE.parent))
from ed25519_strict import certified as C  # noqa: E402
from ed25519_strict import corpus  # noqa: E402
from ed25519_strict import key_registry as R  # noqa: E402
from ed25519_strict.policy_context import cache_key  # noqa: E402
from ed25519_strict.strict_node import boundary_verdict, consensus_epoch, identity_r_signature  # noqa: E402
from witness_m2 import rig  # noqa: E402

SIDECAR_FORMAT = "woven-m3/policy-node-sidecar/v3"     # v2: the key-policy registry; v3: a witness's trust.domain
EXIT_REFUSED = 3
MUTATIONS = ("consensus_legacy", "consensus_genesis_epoch", "witness_legacy", "seed_legacy", "gate_open",
             "skip_manifest_check", "claimed_policy", "cache_without_policy", "skip_startup_checks",
             "skip_key_authorization", "skip_body_binding", "keyring_key", "trust_presented_peers",
             "skip_registry_admission")
SEED_QUARANTINE = "seed_policy_quarantine"
ENDPOINT_FIELDS = ("witness_id", "host", "port", "ed25519_pub_hex", "tls_cert_sha256", "anchor_generation")


class StartupError(Exception):
    CODES = ("SIDECAR_MALFORMED", "CONFIG_MISMATCH", "KEYRING_MISMATCH", "MANIFEST_MISMATCH", "SEED_CONFIG_MISMATCH")

    def __init__(self, code: str, detail: str = "") -> None:
        assert code in self.CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class Context:
    boundary: str                 # "consensus", "witness" or "seed"
    policy: str
    keys: frozenset
    epoch: Optional[int] = None
    vid: Optional[str] = None


def input_key(pub: bytes, msg: bytes, sig: bytes) -> str:
    h = hashlib.sha256()
    for part in (pub, msg, sig):
        h.update(len(part).to_bytes(8, "big"))
        h.update(part)
    return h.hexdigest()


class Gate:
    """The runner's `ed25519_verify_any`, refusing any call outside an authorized context."""

    def __init__(self, runner_file: str, legacy: Callable[[bytes, bytes, bytes], bool],
                 strict: Callable[[bytes, bytes, bytes], Tuple[bool, str]],
                 log: Callable[[Dict[str, Any]], None], mutation: Optional[str]) -> None:
        self._runner_file = runner_file
        self.legacy, self.strict, self.log, self.mutation = legacy, strict, log, mutation
        self._tl = threading.local()
        self._memo: Dict[bytes, Tuple[bool, str, str]] = {}
        self._seen: set = set()
        self._lock = threading.Lock()

    @contextlib.contextmanager
    def context(self, ctx: Context) -> Iterator[None]:
        prev = getattr(self._tl, "ctx", None)
        self._tl.ctx = ctx
        try:
            yield
        finally:
            self._tl.ctx = prev

    def stack(self) -> List[str]:
        """The runner frames above this call, innermost first, as name:line (at most six)."""
        out: List[str] = []
        f = sys._getframe(1)
        while f is not None and len(out) < 6:
            if f.f_code.co_filename == self._runner_file:
                out.append(f"{f.f_code.co_name}:{f.f_lineno}")
            f = f.f_back
        return out

    def event(self, code: str, boundary: str, **extra: Any) -> None:
        self.log(dict(extra, event="refused", code=code, boundary=boundary, stack=self.stack()))

    def verify(self, pub: bytes, msg: bytes, sig: bytes) -> bool:
        pub, msg, sig = bytes(pub), bytes(msg), bytes(sig)
        ctx: Optional[Context] = getattr(self._tl, "ctx", None)
        k = input_key(pub, msg, sig)
        if ctx is None:
            if self.mutation == "gate_open":                 # planted: a permissive fallback
                ok = bool(self.legacy(pub, msg, sig))
                self._row(k, pub, msg, sig, ok, "", Context("none", C.LEGACY, frozenset()), "legacy", False)
                return ok
            self.event("NO_CONTEXT", "none", k=k)
            return False
        if pub not in ctx.keys and self.mutation != "skip_key_authorization":    # planted: any key verifies
            self.event("KEY_NOT_AUTHORIZED", ctx.boundary, k=k, epoch=ctx.epoch, vid=ctx.vid)
            return False
        ck = cache_key("" if self.mutation == "cache_without_policy" else ctx.policy, pub, msg, sig)
        with self._lock:
            hit = self._memo.get(ck)
        memo = hit is not None
        if hit is None:
            try:
                if ctx.policy == C.STRICT:
                    ok, reason = self.strict(pub, msg, sig)
                    hit = (bool(ok), reason, "strict-boundary")
                elif ctx.policy == C.LEGACY:
                    hit = (bool(self.legacy(pub, msg, sig)), "", "legacy")
                else:
                    raise AssertionError(ctx.policy)
            except Exception as e:    # noqa: BLE001  (a verifier failure is a rejection, never a fallback)
                self.event("VERIFIER_FAILED", ctx.boundary, k=k, detail=str(e)[-300:])
                return False
            with self._lock:
                self._memo[ck] = hit
        ok, reason, verifier = hit
        self._row(k, pub, msg, sig, ok, reason, ctx, verifier, memo)
        return ok

    def _row(self, k: str, pub: bytes, msg: bytes, sig: bytes, ok: bool, reason: str, ctx: Context,
             verifier: str, memo: bool) -> None:
        row: Dict[str, Any] = {"k": k, "ok": ok, "reason": reason, "boundary": ctx.boundary, "policy": ctx.policy,
                               "verifier": verifier, "epoch": ctx.epoch, "vid": ctx.vid, "memo": memo,
                               "stack": self.stack()}
        with self._lock:
            first = k not in self._seen
            self._seen.add(k)
        if first:
            row.update(pub=pub.hex(), msg=msg.hex(), sig=sig.hex())
        self.log(row)


class PolicyNode:
    """The wrappers and the gate for one process. `install()` patches the runner module and returns
    a function that undoes it (tests); the CLI installs for the process's life."""

    def __init__(self, m: Any, *, binary: str, log: Callable[[Dict[str, Any]], None],
                 chain: Optional[C.CertifiedChain] = None, manifest: Optional[C.WitnessClusterManifest] = None,
                 seed_config: Optional[C.SeedServiceConfig] = None, mutation: Optional[str] = None,
                 legacy: Optional[Callable[[bytes, bytes, bytes], bool]] = None) -> None:
        assert mutation is None or mutation in MUTATIONS, mutation
        self.m, self.chain, self.manifest, self.seed_config, self.mutation = m, chain, manifest, seed_config, mutation
        self.binary = binary
        self.log = log
        self.quarantined: Dict[str, str] = {}             # boundary -> code
        self.registry: Optional[R.KeyPolicyRegistry] = None   # set by the startup that admitted the config
        self.gate = Gate(m.__file__, legacy if legacy is not None else m.ed25519_verify_any,
                         lambda p, s_msg, s: boundary_verdict(binary, p, s_msg, s), log, mutation)

    # -- quarantine (DG-Q)
    def quarantine(self, boundary: str, code: str, **extra: Any) -> None:
        first = boundary not in self.quarantined
        self.quarantined.setdefault(boundary, code)
        self.log(dict(extra, event="quarantine", boundary=boundary, code=code, first=first))

    # -- consensus
    def consensus(self, orig: Callable[..., bool], kr: Any, vid: str, msg: bytes, sig_hex: str) -> bool:
        assert self.chain is not None
        msg = bytes(msg)
        epoch = consensus_epoch(msg)
        if epoch is None:
            self.gate.event("NOT_CONSENSUS", "consensus", vid=vid)
            return False
        if self.mutation == "consensus_genesis_epoch":       # planted: a context not named by the signed bytes
            epoch = self.chain.genesis_epoch
        try:
            roster = self.chain.roster(epoch)
        except C.CertError:
            self.gate.event("UNKNOWN_EPOCH", "consensus", epoch=epoch, vid=vid)
            return False
        body = json.loads(msg.decode("utf-8"))
        named = body.get("signer") if body.get("type") == "VOTE" else body.get("proposer")
        if self.mutation != "skip_body_binding" and (body.get("domain") != roster.domain or named != vid):
            self.gate.event("BODY_MISMATCH", "consensus", epoch=epoch, vid=vid)
            return False
        if self.mutation == "keyring_key":                   # planted: the keyring's key, not the certified one
            key = kr._pubs.get(vid)
        else:
            key = roster.key(vid)
            if key is None:
                self.gate.event("NOT_MEMBER", "consensus", epoch=epoch, vid=vid)
                return False
            if kr._pubs.get(vid) != key:
                self.gate.event("KEYRING_MISMATCH", "consensus", epoch=epoch, vid=vid)
                return False
        policy = C.LEGACY if self.mutation == "consensus_legacy" else roster.sig_policy
        with self.gate.context(Context("consensus", policy, frozenset({key}), epoch, vid)):
            return orig(kr, vid, msg, sig_hex)

    # -- witness evidence
    def witness(self, orig: Callable[..., Any], raw: bytes, ep: Any, verify_sig: bool) -> Any:
        if not verify_sig:
            return orig(raw, ep, verify_sig)               # unsigned (PING, SEED_CHALLENGE): no signature accepted
        assert self.manifest is not None
        if "witness" in self.quarantined:
            self.gate.event("QUARANTINED", "witness", witness=getattr(ep, "witness_id", None))
            return None
        theirs = {f: getattr(ep, f, None) for f in ENDPOINT_FIELDS}
        rec = self.manifest.endpoint(theirs["witness_id"]) if isinstance(theirs["witness_id"], str) else None
        if self.mutation == "skip_manifest_check":           # planted: trust the endpoint as given
            try:
                key = bytes.fromhex(theirs["ed25519_pub_hex"])
            except (TypeError, ValueError):
                return None
        else:
            if rec is None or rec.runner_dict() != theirs:
                self.quarantine("witness", "MANIFEST_MISMATCH", witness=theirs["witness_id"])
                return None
            key = bytes.fromhex(rec.ed25519_pub_hex)
        policy = self.manifest.sig_policy
        if self.mutation == "witness_legacy":
            policy = C.LEGACY
        elif self.mutation == "claimed_policy":                # planted: a peer-supplied override
            try:
                claimed = json.loads(bytes(raw).decode("utf-8")).get("sig_policy")
            except Exception:    # noqa: BLE001
                claimed = None
            if claimed in C.RANK:
                policy = claimed
        with self.gate.context(Context("witness", policy, frozenset({key}), None, theirs["witness_id"])):
            return orig(raw, ep, verify_sig)

    # -- seed answers
    def seed(self, orig: Callable[..., Optional[str]], witness_id: str, peers: Any, kid: str, nonce: str,
             state: Any, answers: Any) -> Optional[str]:
        sc = self.seed_config
        if sc is None:
            self.quarantine("seed", "NO_SEED_CONFIG")
            return SEED_QUARANTINE
        if "seed" in self.quarantined:
            self.gate.event("QUARANTINED", "seed")
            return SEED_QUARANTINE
        if self.mutation == "trust_presented_peers":         # planted: the peers as presented, not the config's
            keys = frozenset(bytes.fromhex(p["pub"]) for w, p in peers.items() if w != witness_id)
        else:
            if witness_id != sc.witness_id or peers != sc.runner_peers():
                self.quarantine("seed", "SEED_CONFIG_MISMATCH")
                return SEED_QUARANTINE
            keys = sc.peer_keys(exclude=witness_id)
        policy = C.LEGACY if self.mutation == "seed_legacy" else sc.sig_policy
        with self.gate.context(Context("seed", policy, keys, None, witness_id)):
            return orig(witness_id, peers, kid, nonce, state, answers)

    def install(self) -> Callable[[], None]:
        m = self.m
        saved = {"ed25519_verify_any": m.ed25519_verify_any, "parse_witness_reply": m.parse_witness_reply,
                 "verify_seed_answers": m.verify_seed_answers}
        saved_verify_hex = m.Ed25519Keyring.verify_hex
        node = self
        m.ed25519_verify_any = self.gate.verify
        if self.chain is not None:
            orig_vh = saved_verify_hex

            def verify_hex(kr: Any, vid: str, msg: bytes, sig_hex: str) -> bool:
                return node.consensus(orig_vh, kr, vid, msg, sig_hex)
            m.Ed25519Keyring.verify_hex = verify_hex
        if self.manifest is not None:
            orig_pw = saved["parse_witness_reply"]

            def parse_witness_reply(raw: bytes, ep: Any, verify_sig: bool) -> Any:
                return node.witness(orig_pw, raw, ep, verify_sig)
            m.parse_witness_reply = parse_witness_reply
        orig_vs = saved["verify_seed_answers"]

        def verify_seed_answers(witness_id: str, peers: Any, kid: str, nonce: str, state: Any, answers: Any) -> Optional[str]:
            return node.seed(orig_vs, witness_id, peers, kid, nonce, state, answers)
        m.verify_seed_answers = verify_seed_answers

        def restore() -> None:
            for name, fn in saved.items():
                setattr(m, name, fn)
            m.Ed25519Keyring.verify_hex = saved_verify_hex
        return restore

    @contextlib.contextmanager
    def installed(self) -> Iterator["PolicyNode"]:
        restore = self.install()
        try:
            yield self
        finally:
            restore()


# ----------------------------------------------------------------------------- startup

def dispatch(m: Any, binary: str) -> C.Verify:
    """(policy, key, msg, sig) -> accepted, for certificate checks at startup: STRICT-1 through the
    Rust boundary, LEGACY-0 through the runner's own verifier."""
    legacy = m.ed25519_verify_any

    def verify(policy: str, key: bytes, msg: bytes, sig: bytes) -> bool:
        if policy == C.STRICT:
            return boundary_verdict(binary, key, msg, sig)[0]
        if policy == C.LEGACY:
            return bool(legacy(key, msg, sig))
        raise C.CertError("UNKNOWN_POLICY", repr(policy))
    return verify


def _sidecar(d: object, role: str, fields: Tuple[str, ...]) -> Mapping[str, Any]:
    if not isinstance(d, dict) or set(d) != set(("format", "role") + fields) or d.get("format") != SIDECAR_FORMAT \
            or d.get("role") != role:
        raise StartupError("SIDECAR_MALFORMED", f"expected {SIDECAR_FORMAT} for a {role}")
    return d


def _authority(trust: object, pin_field: str, extra: Tuple[str, ...] = ()) -> Tuple[bytes, Optional[str]]:
    if not isinstance(trust, dict) or set(trust) != {"config_authority_key", pin_field, "registry_head", *extra}:
        raise StartupError("SIDECAR_MALFORMED", "trust")
    key = C._lower_hex(trust["config_authority_key"], 32)
    pin = trust[pin_field]
    if key is None or not (pin is None or C._lower_hex(pin, 32) is not None):
        raise StartupError("SIDECAR_MALFORMED", "trust values")
    return key, pin


def check_validator_cfg(m: Any, cfg: Mapping[str, Any], chain: C.CertifiedChain,
                        manifest: C.WitnessClusterManifest) -> None:
    if cfg.get("genesis_epoch") != chain.genesis_epoch:
        raise StartupError("CONFIG_MISMATCH", f"genesis_epoch {cfg.get('genesis_epoch')} != {chain.genesis_epoch}")
    pinned = cfg.get("pinned_rosters")
    if not isinstance(pinned, dict) or sorted(pinned) != sorted(str(e) for e in chain.epochs):
        raise StartupError("CONFIG_MISMATCH", "pinned roster epochs differ from the certified epochs")
    for e in chain.epochs:
        if pinned[str(e)] != chain.roster(e).runner_dict():
            raise StartupError("CONFIG_MISMATCH", f"pinned roster {e} differs from the certified roster")
    ids = tuple(cfg.get("all_validators") or ())
    kr = m.Ed25519Keyring(ids)
    for e in chain.epochs:
        for mem in chain.roster(e).members:
            if mem.vid not in ids or bytes.fromhex(kr.pub_hex(mem.vid)) != mem.key:
                raise StartupError("KEYRING_MISMATCH", f"{mem.vid} at epoch {e}")
    if manifest.validator_id != cfg.get("validator_id"):
        raise StartupError("MANIFEST_MISMATCH", f"manifest of {manifest.validator_id!r}")
    if not manifest.matches_runner(cfg.get("witness_endpoints")):
        raise StartupError("MANIFEST_MISMATCH", "witness_endpoints differ from the manifest")


def startup_validator(m: Any, cfg: Mapping[str, Any], sidecar: object, *, binary: str,
                      log: Callable[[Dict[str, Any]], None], mutation: Optional[str] = None,
                      registry_state: Optional[str] = None, registry_mutation: Optional[str] = None) -> PolicyNode:
    sc = _sidecar(sidecar, "validator", ("chain", "trust", "manifest", "registry"))
    verify = dispatch(m, binary)
    chain = C.CertifiedChain.from_sidecar(sc["chain"], verify)
    authority, pin = _authority(sc["trust"], "manifest_digest")
    if pin is None:
        raise StartupError("SIDECAR_MALFORMED", "a validator's manifest is pinned by digest")
    manifest = C.verify_config(C.WitnessClusterManifest, sc["manifest"], authority, verify, pin)
    if mutation != "skip_startup_checks":
        check_validator_cfg(m, cfg, chain, manifest)
    registry = None
    if mutation != "skip_registry_admission":               # planted: start without the registry's admission
        registry = R.startup_admission(manifest, chain.domain, sc["registry"], sc["trust"]["registry_head"], authority,
                                       verify, registry_state, registry_mutation)
    node = PolicyNode(m, binary=binary, log=log, chain=chain, manifest=manifest, mutation=mutation)
    node.registry = registry
    return node


def startup_witness(m: Any, cfg: Mapping[str, Any], sidecar: object, *, binary: str,
                    log: Callable[[Dict[str, Any]], None], mutation: Optional[str] = None,
                    registry_state: Optional[str] = None, registry_mutation: Optional[str] = None) -> PolicyNode:
    sc_ = _sidecar(sidecar, "witness", ("trust", "seed_config", "registry"))
    verify = dispatch(m, binary)
    authority, pin = _authority(sc_["trust"], "seed_config_digest", ("domain",))
    domain = sc_["trust"]["domain"]
    anchored = cfg.get("anchor_path") is not None
    seed_config = None
    if anchored:
        if sc_["seed_config"] is None or pin is None:
            raise StartupError("SIDECAR_MALFORMED", "an anchored witness needs a pinned seed-service config")
        if not isinstance(domain, str) or not domain:
            raise StartupError("SIDECAR_MALFORMED", "an anchored witness needs a pinned registration domain")
        seed_config = C.verify_config(C.SeedServiceConfig, sc_["seed_config"], authority, verify, pin)
        if mutation != "skip_startup_checks":
            me = cfg.get("witness_id")
            own = corpus.public_key(bytes.fromhex(cfg["seed_hex"])).hex()
            mine = next((p for p in seed_config.peers if p.witness_id == me), None)
            if seed_config.witness_id != me or seed_config.generation != cfg.get("anchor_generation") \
                    or mine is None or mine.pub_hex != own:
                raise StartupError("SEED_CONFIG_MISMATCH", f"{me}: identity, generation or key")
            try:
                on_disk = json.loads(Path(cfg["peers_path"]).read_text(encoding="utf-8"))
            except (KeyError, OSError, ValueError) as e:
                raise StartupError("SEED_CONFIG_MISMATCH", f"peers file: {e}") from None
            if on_disk != seed_config.runner_peers():
                raise StartupError("SEED_CONFIG_MISMATCH", "the peers file differs from the certified peers")
        registry = None
        if mutation != "skip_registry_admission":           # planted: start without the registry's admission
            registry = R.startup_admission(seed_config, domain, sc_["registry"], sc_["trust"]["registry_head"], authority,
                                           verify, registry_state, registry_mutation)
    elif sc_["seed_config"] is not None or pin is not None or sc_["registry"] is not None \
            or sc_["trust"]["registry_head"] is not None or domain is not None:
        raise StartupError("SIDECAR_MALFORMED", "a seed-service config, registry or domain for a witness without an anchor")
    else:
        registry = None
    node = PolicyNode(m, binary=binary, log=log, seed_config=seed_config, mutation=mutation)
    node.registry = registry
    return node


# ----------------------------------------------------------------------------- CLI

def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--role", required=True, choices=("validator", "witness"))
    ap.add_argument("--cfg", required=True)
    ap.add_argument("--sidecar", required=True)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--identity-r", action="store_true")
    ap.add_argument("--mutation", choices=MUTATIONS)
    ap.add_argument("--registry-state", help="the node's key-registry high-water file (required with a configuration)")
    ap.add_argument("--registry-mutation", choices=R.MUTATIONS)
    a = ap.parse_args(argv)
    binary = str(Path(a.bin).resolve())
    assert Path(binary).is_file(), binary

    m = rig.load_runner()
    cfg = json.loads(Path(a.cfg).read_text(encoding="utf-8"))
    sidecar = json.loads(Path(a.sidecar).read_text(encoding="utf-8"))
    me = cfg["validator_id"] if a.role == "validator" else cfg["witness_id"]
    logf = open(a.log, "a", encoding="utf-8")  # noqa: SIM115  (kept open for the process's life)
    lock = threading.Lock()

    def log(row: Dict[str, Any]) -> None:
        with lock:
            logf.write(json.dumps(dict(row, node=me), sort_keys=True) + "\n")
            logf.flush()

    start = startup_validator if a.role == "validator" else startup_witness
    try:
        node = start(m, cfg, sidecar, binary=binary, log=log, mutation=a.mutation,
                     registry_state=a.registry_state, registry_mutation=a.registry_mutation)
    except (C.CertError, StartupError, R.RegistryError) as e:
        log({"event": "startup_refused", "code": e.code, "detail": str(e)})
        print(f"policy_node: refused to start: {e}", file=sys.stderr)
        logf.close()
        return EXIT_REFUSED
    log({"event": "started", "role": a.role, "mutation": a.mutation,
         "epochs": list(node.chain.epochs) if node.chain else None})
    node.install()
    if a.identity_r:
        if a.role == "validator":
            original_sign = m.Ed25519Keyring.sign_hex

            def sign_hex(self: Any, vid: str, msg: bytes) -> str:
                if vid == me:
                    return identity_r_signature(self._seeds[vid], msg).hex()
                return original_sign(self, vid, msg)
            m.Ed25519Keyring.sign_hex = sign_hex
        else:
            m.ed25519_sign_any = identity_r_signature      # the witness signs only receipts
    try:
        if a.role == "validator":
            return m.run_validator_node(a.cfg)
        m.run_witness_daemon(a.cfg)
        return 0
    finally:
        logf.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
