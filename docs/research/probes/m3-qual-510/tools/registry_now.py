"""Today's crates.io record of curve25519-dalek 5.1.0: checksum, yanked flag, publish time.

Usage: python3 -I registry_now.py <expected sha256>
Exit 0 when the API's checksum equals the expected one and the version is not yanked. Stdlib only.
"""
import json
import sys
import urllib.request
from datetime import datetime, timezone

URL = "https://crates.io/api/v1/crates/curve25519-dalek/5.1.0"


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    req = urllib.request.Request(URL, headers={"User-Agent": "woven-kernel-lock-age-check"})
    with urllib.request.urlopen(req, timeout=30) as response:
        v = json.load(response)["version"]
    print(f"queried {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    print(f"num {v['num']} checksum {v['checksum']} yanked {v['yanked']} created_at {v['created_at']} "
          f"rust_version {v.get('rust_version')}")
    ok = v["checksum"] == argv[1] and not v["yanked"]
    print("MATCH, not yanked" if ok else "MISMATCH or yanked")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
