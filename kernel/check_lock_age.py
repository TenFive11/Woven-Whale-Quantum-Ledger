"""Check that every registry package in a Cargo.lock was published at least 14 days ago.

Usage: python3 -I kernel/check_lock_age.py kernel/Cargo.lock
Exit 0 only if every registry package is old enough; otherwise print each offender.
"""
import json
import re
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone

MIN_AGE = timedelta(days=14)
USER_AGENT = "woven-kernel-lock-age-check"
API = "https://crates.io/api/v1/crates/{name}/{version}"


def registry_packages(lock_text):
    packages = []
    for block in lock_text.split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(\w+) = "([^"]*)"$', block, re.M))
        if fields.get("source", "").startswith("registry+"):
            packages.append((fields["name"], fields["version"]))
    return packages


def created_at(name, version):
    request = urllib.request.Request(
        API.format(name=name, version=version), headers={"User-Agent": USER_AGENT}
    )
    last = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                body = json.load(response)
            return datetime.fromisoformat(body["version"]["created_at"])
        except Exception as exc:  # network or parse trouble: retry, then report
            last = exc
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"{name} {version}: {last}")


def main(argv):
    if len(argv) != 2:
        print("usage: check_lock_age.py <Cargo.lock>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as handle:
        packages = registry_packages(handle.read())
    now = datetime.now(timezone.utc)
    offenders = []
    for name, version in packages:
        try:
            created = created_at(name, version)
        except RuntimeError as exc:
            offenders.append(f"UNKNOWN {exc}")
            continue
        age = now - created
        status = "ok" if age >= MIN_AGE else "TOO NEW"
        print(f"{status} {name} {version} created {created.isoformat()} age_days {age.days}")
        if age < MIN_AGE:
            offenders.append(f"TOO NEW {name} {version} (age {age.days} days)")
        time.sleep(1)
    print(f"checked {len(packages)} registry packages at {now.isoformat()}")
    for line in offenders:
        print(f"OFFENDER {line}")
    return 1 if offenders else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
