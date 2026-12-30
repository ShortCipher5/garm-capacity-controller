"""Compare archived synthetic role manifests. No site or binary access."""
import json
import sys

ROLES = ("gateway", "writer", "observer")
DEPENDENCIES = {
    "advisory": {"stock preview": ("observer", "gateway")},
    "simulated": {"message exchange": ("gateway", "writer"),
                  "ledger recovery": ("writer",)},
    "installed": {"gateway identity": ("gateway",), "writer custody": ("writer",),
                  "joint handoff": ("gateway", "writer"), "inventory": ("observer",)},
}


def version(value):
    return type(value) is int and value > 0


def manifest_errors(role, artifact):
    if not isinstance(artifact, dict) or not artifact:
        return ["missing artifact"]
    errors = []
    package = artifact.get("package")
    if not isinstance(package, str) or not package.strip():
        errors.append("package")
    fields = ["interface", "revision"]
    lists = []
    if role in ("gateway", "writer"):
        fields.append("sends")
        lists.append("reads")
    if role == "writer":
        lists.append("schemas")
    errors.extend(key for key in fields if not version(artifact.get(key)))
    for key in lists:
        values = artifact.get(key)
        if not isinstance(values, list) or not values or not all(map(version, values)):
            errors.append(key)
    return errors


def settings(artifact):
    values = artifact.get("settings")
    return values if isinstance(values, dict) else {}


def pair(gateway, writer):
    errors = [role + " invalid or missing " + key
              for role, artifact in (("gateway", gateway), ("writer", writer))
              for key in manifest_errors(role, artifact)]
    if errors:
        return errors
    holds = []
    if gateway.get("sends") not in writer.get("reads", []) or not gateway.get("sends"):
        holds.append("writer cannot read request revision; retain previous gateway")
    if writer.get("sends") not in gateway.get("reads", []) or not writer.get("sends"):
        holds.append("gateway cannot read response revision; upgrade reader first")
    return holds


def timeline(events):
    operations = {}
    for event in events:
        operation = event["operation"]
        operations.setdefault(operation, []).append(event)
    output = []
    for number, rows in enumerate(operations.values(), 1):
        rows.sort(key=lambda e: e["sequence"])
        uncertain = any(a["time"] + a["error"] >= b["time"] - b["error"]
                        for a, b in zip(rows, rows[1:]))
        phases = [x["phase"] for x in rows]
        complete = ([x["sequence"] for x in rows] == list(range(1, len(rows)+1))
                    and phases == ["accepted", "recorded", "confirmed"])
        output.append(dict(operation=number, clock_uncertain=uncertain,
                           outcome="confirmed" if complete else "unresolved",
                           events=[(r["role"], r["process"], r["phase"]) for r in rows]))
    return output


def compare(f):
    old, new = f["previous"], f["candidate"]
    required = f["required"]
    drift = {}
    for role in ROLES:
        a, b = old.get(role), new.get(role)
        if not isinstance(a, dict) or not isinstance(b, dict) or not a or not b:
            drift[role] = ["missing artifact"]
            continue
        invalid = set(manifest_errors(role, a) + manifest_errors(role, b))
        changes = [k for k in ("package", "interface", "revision", "reads", "sends", "schemas")
                   if k in invalid or a.get(k) != b.get(k)]
        for key in required[role]:
            before, after = settings(a).get(key), settings(b).get(key)
            if after is None or type(before) is not type(after) or before != after:
                changes.append("required setting " + key)
        drift[role] = changes
    delta = {mode: {name: "repeat" if any(drift[r] for r in deps) else "unchanged"
                    for name, deps in checks.items()} for mode, checks in DEPENDENCIES.items()}
    bundles = {"previous": old, "candidate": new}
    calls = {g + "/" + w: pair(gw.get("gateway"), wr.get("writer"))
             for g, gw in bundles.items() for w, wr in bundles.items()}
    fallback = f.get("fallback")
    rollback = []
    if not isinstance(fallback, dict) or not fallback:
        rollback.append("fallback missing")
    else:
        if not version(f.get("retained_schema")) or "schemas" in manifest_errors("writer", fallback) or f["retained_schema"] not in fallback["schemas"]:
            rollback.append("fallback cannot read retained schema")
        for key in required["writer"]:
            if settings(fallback).get(key) is None:
                rollback.append("fallback missing required setting " + key)
        rollback.extend(pair(old.get("gateway"), fallback))
    growth = {}
    if any(type(n) is not int or n < 0 for n in [f["days"], f["per_day"], *(
            n for row in f["retention"].values() for n in row.values())]):
        raise ValueError("invalid retention quantities")
    for stream in ("ledger", "audit", "diagnostic"):
        row = f["retention"][stream]
        count = f["per_day"] * f["days"] * row["records"]
        retained = min(count, row["records"] * f["per_day"] * row["keep_days"])
        # Unknown obligations may predate the modeled horizon. Count their
        # pinned bytes separately and never put them in the eviction set.
        growth[stream] = dict(gross_bytes=count * row["bytes"] + row["pinned_bytes"],
                              retained_bytes=retained * row["bytes"] + row["pinned_bytes"],
                              pinned_bytes=row["pinned_bytes"])
    return dict(fixture_revision=f["revision"], drift=drift,
                artifacts={name: {r: bundle[r].get("package") if isinstance(bundle.get(r), dict)
                                  and isinstance(bundle[r].get("package"), str) else None for r in ROLES}
                           for name, bundle in bundles.items()},
                checks=delta, calls=calls, fallback_present=isinstance(fallback, dict) and bool(fallback),
                rollback_holds=rollback, incident=timeline(f["events"]), growth=growth,
                holds=["independent installed evidence required", "no provisioning authority"],
                installed_acceptance=False, provisioning=False)


if __name__ == "__main__":
    json.dump(compare(json.load(sys.stdin)), sys.stdout, sort_keys=True, indent=2)
