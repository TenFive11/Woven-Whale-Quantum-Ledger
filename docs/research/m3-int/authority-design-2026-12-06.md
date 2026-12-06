# M3 configuration authority: design direction (2026-12-06, ruling 3)

The owner's final M3 ruling of 2026-12-06 approves a configuration authority **as a design
direction only**: "documented now, but do not expand it into a new general authority
implementation program". This note records that direction and its obligations. Nothing here is
implemented, and the general authority expansion stays FROZEN.

Labels: **Argued** (reasoning), **Open** (an obligation not met).

## 1. What the research code uses today

- The key-policy registry (`../probes/m3-key-policy/README.md`) and the configuration
  certificates (`../probes/m3-int-06/README.md`) are signed by one research authority key,
  `config_authority_key`, under STRICT-1 and with their own domain tags.
- Every node replays the registry against its own pinned head and high-water mark. It can detect a
  fork only against what it has itself pinned or seen.

The research key is a single key held by the test harness. It is not a production authority.

## 2. The approved direction

| Property | Direction |
|---|---|
| Administration | Independent of the consensus operators, the witness operators and the seed hosts. No custodian runs a consensus, witness or seed host (disjoint custody) |
| Control | Threshold: proposed 3 of 5 custodians |
| Custody | Each share in an HSM |
| Output | The same signed artefacts the research code verifies: registry entries, manifest and seed-config certificates. A threshold signature or a set of 3 custodian signatures over the same bytes; the format is not chosen |
| Scope | Configuration only: witness manifests, seed configs, the key-policy registry and its retirements. It has no consensus role and no witness role |

## 3. The intersection caveat (Argued, from the ruling)

With n = 5 and t = 3, two quorums Q1 and Q2 satisfy |Q1 ∩ Q2| ≥ 2t − n = 1. So two conflicting
artefacts, for example two different registry entries at one sequence number, can each carry a valid
quorum, provided **one** custodian signs both. Take Q1 = {A, B, M} and Q2 = {C, D, M}. If M is
Byzantine, it signs both entries and the registry forks, even though A, B, C and D each signed only
once.

Fork-freedom against f Byzantine custodians therefore needs **both** of these:

1. **Non-equivocation and continuity at every honest custodian.** Each signs at most one entry per
   (registry, seq), and only on top of the previous head it signed (a monotone counter in the HSM,
   or an append-only log it cannot rewrite). This counter must survive restoration, which is the
   same rollback question as Assumption A. Without it, even honest custodians can fork the registry
   through concurrent issuance or a restored backup.
2. **A threshold large enough that every pair of quorums shares an honest custodian:**
   2t − n ≥ f + 1.

Condition 1 alone does **not** stop a Byzantine custodian in the intersection. At n = 5:

| t | Byzantine custodians tolerated without a fork (f ≤ 2t − n − 1) | Unavailable custodians that block every change (n − t + 1) |
|---|---|---|
| 3 | 0 | 3 |
| 4 | 2 | 2 |
| 5 | 4 | 1 |

So the proposed 3 of 5 is fork-free only if no custodian is Byzantine. 4 of 5 stays fork-free with
up to 2 Byzantine custodians, at the cost of availability: two unavailable or refusing custodians
block every change. These are safety counts only. Making progress also needs t custodians that are
willing and available.

An alternative is to detect a fork rather than prevent it: a transparency log or gossip of signed
heads between nodes. It is not designed here.

The threshold, f and the non-equivocation mechanism must be chosen before any production use. Until
then, authority non-equivocation is **Open** (`../probes/m3-key-policy/README.md` §2, last row).

## 4. Production obligations (Open; none started)

These stay production obligations under PRODUCTION_NO_GO:
- named custodians and their independence from consensus, witness and seed operators;
- the HSM model, key ceremony and share backup;
- the threshold signature scheme, or the multi-signature format, and its verification under
  STRICT-1;
- custodian non-equivocation (§3), and its survival across backup restoration;
- distribution of the registry head to every node (the pin in `trust.registry_head`), and the
  procedure for raising it;
- certification of the STRICT-1 readiness probe identity and its removal or segregation after
  acceptance (`../probes/m3-readiness/README.md` §5);
- revocation and retirement procedures, which the registry's `retire` entries record but do not
  decide.
