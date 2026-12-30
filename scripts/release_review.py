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


def positive_integer(value):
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
    errors.extend(key for key in fields if not positive_integer(artifact.get(key)))
    for key in lists:
        values = artifact.get(key)
        if not isinstance(values, list) or not values or not all(map(positive_integer, values)):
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
        operation = event.get("operation")
        if not positive_integer(operation):
            raise ValueError("missing or invalid synthetic operation number")
        operations.setdefault(operation, []).append(event)
    output = []
    for number, rows in sorted(operations.items()):
        rows.sort(key=lambda e: e["sequence"] if positive_integer(e.get("sequence")) else 0)
        clocks = all(type(row.get("time")) is int and type(row.get("error")) is int
                     and row["error"] >= 0 for row in rows)
        uncertain = not clocks or any(
            a["time"] + a["error"] >= b["time"] - b["error"]
            for a, b in zip(rows, rows[1:]))
        complete = (all(positive_integer(row.get("sequence")) and positive_integer(row.get("process"))
                        for row in rows)
                    and [(row["sequence"], row.get("role"), row.get("phase")) for row in rows]
                    == [(1, "gateway", "accepted"), (2, "writer", "recorded"),
                        (3, "gateway", "confirmed")])
        output.append(dict(operation=number, clock_uncertain=uncertain,
                           outcome="confirmed" if complete else "unresolved",
                           events=[(r.get("role"), r.get("process"), r.get("phase")) for r in rows]))
    return output


def schema_holds(writer, schema):
    if not isinstance(writer, dict) or not writer or "schemas" in manifest_errors("writer", writer):
        return ["writer schema evidence missing or invalid"]
    if not positive_integer(schema) or schema not in writer["schemas"]:
        return ["writer cannot read retained schema"]
    return []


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
        if schema_holds(fallback, f.get("retained_schema")):
            rollback.append("fallback cannot read retained schema")
        for key in required["writer"]:
            if settings(fallback).get(key) is None:
                rollback.append("fallback missing required setting " + key)
            else:
                previous = old.get("writer")
                reviewed = settings(previous).get(key) if isinstance(previous, dict) else None
                actual = settings(fallback)[key]
                if type(actual) is not type(reviewed) or actual != reviewed:
                    rollback.append("fallback differs from reviewed setting " + key)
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
                reader_holds={name: schema_holds(bundle.get("writer"), f.get("retained_schema"))
                              for name, bundle in bundles.items()},
                rollback_holds=rollback, incident=timeline(f["events"]), growth=growth,
                holds=["independent installed evidence required", "no provisioning authority"],
                installed_acceptance=False, provisioning=False)


if __name__ == "__main__":
    json.dump(compare(json.load(sys.stdin)), sys.stdout, sort_keys=True, indent=2)
