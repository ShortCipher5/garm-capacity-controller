"""Compare public artifact inventories without including private advisory details."""
import argparse
from datetime import date, timezone, datetime
import hashlib
import json
from pathlib import Path
import re

from release_inventory import compare, digest


def delta(old, new):
    if not new or len({v["source"] for v in new.values()}) != 1:
        raise ValueError("missing or mixed build")
    for report in [*old.values(), *new.values()]:
        if (not re.fullmatch("[a-f0-9]{64}", report["sha256"])
                or not re.fullmatch("[a-f0-9]{40}", report["source"])):
            raise ValueError("invalid artifact provenance")
    changes = {}
    for key in sorted(old.keys() | new.keys()):
        if key not in old or key not in new:
            changes[key] = {"state": "added" if key in new else "removed",
                            "artifact": new.get(key, old.get(key))}
            continue
        before, after = old[key], new[key]
        diff = compare(before, after)
        if diff or any(before.get(f) != after.get(f) for f in ("sha256", "image_id")):
            changes[key] = {"state": "changed", "components": diff,
                            "previous": before["sha256"], "current": after["sha256"]}
    return changes


def decision(changes, review, today):
    fingerprint = hashlib.sha256(json.dumps(changes, sort_keys=True).encode()).hexdigest()
    state = "pending" if changes else "unchanged"
    if changes and review.get("digest") == fingerprint:
        if review.get("decision") == "accepted":
            state = "accepted"
        elif review.get("decision") == "exception" and today < date.fromisoformat(review["expires"]):
            state = "exception"
    return {"digest": fingerprint, "state": state, "owner": "release-maintainers"}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("results", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--digest")
    p.add_argument("--decision", default="{}")
    args = p.parse_args()
    old = {}
    if args.baseline:
        if digest(args.baseline) != args.digest:
            raise ValueError("untrusted prior release")
        old = json.loads(args.baseline.read_text())
        if not old:
            raise ValueError("empty prior release")
    new = {f.stem.removeprefix("inventory-"): json.loads(f.read_text())
           for f in args.results.glob("inventory-*.json")}
    changes = delta(old, new)
    review = decision(changes, json.loads(args.decision or "{}"), datetime.now(timezone.utc).date())
    (args.results / "release-inventory.json").write_text(json.dumps(new, sort_keys=True))
    (args.results / "release-delta.json").write_text(json.dumps({
        "baseline": args.digest, "changes": changes, "review": review}, sort_keys=True, indent=2))
    print("Release maintainers ·", review["state"], "·", review["digest"])
