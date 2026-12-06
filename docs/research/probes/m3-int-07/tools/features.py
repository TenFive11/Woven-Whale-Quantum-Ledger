"""Resolved features of every curve25519-dalek and ed25519-dalek copy, from
`cargo metadata --locked --offline --format-version 1` (stdin)."""
import json, sys
m = json.load(sys.stdin)
pk = {p["id"]: p for p in m["packages"]}
bad = 0
for n in m["resolve"]["nodes"]:
    p = pk[n["id"]]
    if p["name"] in ("curve25519-dalek", "ed25519-dalek"):
        feats = sorted(n["features"])
        print(f'{p["name"]} {p["version"]} source={p["source"]}')
        print(f'  features={feats}')
        print(f'  deps={sorted(pk[d["pkg"]]["name"] + " " + pk[d["pkg"]]["version"] for d in n["deps"])}')
        if "legacy_compatibility" in feats:
            bad += 1
copies = [(pk[n["id"]]["name"], pk[n["id"]]["version"]) for n in m["resolve"]["nodes"] if pk[n["id"]]["name"] in ("curve25519-dalek", "ed25519-dalek")]
print("copies:", copies)
print("legacy_compatibility present in", bad, "copies")
sys.exit(1 if bad else 0)
