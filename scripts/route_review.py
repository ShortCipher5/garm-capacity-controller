"""Read-only comparison of two synthetic routing catalogs and a frozen inventory."""
import json
import sys

AXES = {"os": {"linux", "windows", "macos"}, "arch": {"arm64", "x64"}}


def selectors(catalog, workflow):
    repo = workflow["repo"]
    values, origin, reasons = {}, {}, []
    for level, layer in (("organization", catalog["defaults"]),
                         ("repository", catalog["overrides"].get(repo, {})),
                         ("workflow", workflow["selectors"])):
        for key, value in layer.items():
            values[key], origin[key] = value, level
    for axis, supported in AXES.items():
        chosen = set(values.get(axis, []))
        if not chosen:
            reasons.append("missing " + axis)
        elif len(chosen) > 1:
            reasons.append("conflicting " + axis)
        elif not chosen <= supported:
            reasons.append("unsupported " + axis)
    return values, origin, reasons


def inspect(catalog, workflow, hosts, at):
    requested, origin, reasons = selectors(catalog, workflow)
    results = {}
    for name, route in catalog["routes"].items():
        if route["queue"] != workflow["queue"]:
            continue
        if not {"*", workflow["repo"]}.intersection(route["allow"]):
            continue
        if reasons or any(not set(requested[k]) <= set(route["labels"].get(k, [])) for k in requested):
            continue
        profile = catalog["profiles"][route["profile"]]
        inherited = "environments" not in profile
        environments = profile.get("environments", catalog["teams"][route["team"]])
        zone = route.get("zone")
        eligible, holds = [], []
        for host in hosts:
            if host["cpu"] < profile["cpu"] or host["environment"] not in environments:
                continue
            checks = {}
            for kind, key in (("image", route["profile"]), ("permission", workflow["repo"]), ("zone", zone)):
                fact = host.get(kind, {}).get(key) if key else None
                state = "unknown"
                if fact:
                    if not fact["from"] <= at < fact["until"]:
                        state = "expired or future"
                    elif fact["approved"] is True:
                        state = "confirmed"
                    else:
                        state = "denied"
                checks[kind] = dict(status=state, observed=fact and fact["from"],
                                    expires=fact and fact["until"])
            if all(c["status"] == "confirmed" for c in checks.values()):
                eligible.append(host["slot"])
            else:
                holds.extend(k for k, c in checks.items() if c["status"] != "confirmed")
            results.setdefault(name, {"observations": []})["observations"].append(checks)
        row = results.setdefault(name, {"observations": []})
        row.update(team=route["team"], profile=route["profile"], inherited=inherited,
                   environments=sorted(environments), slots=sorted(eligible),
                   unresolved=sorted(set(holds)) if row["observations"] else ["capacity or isolation"])
    if not reasons and not results:
        reasons.append("no permitted matching queue")
    return dict(selectors=requested, sources=origin, reasons=reasons, routes=results)


def review(f):
    old, new = f["effective"], f["proposed"]
    unresolved = set()
    changes, orphaned, exposure, broader = [], [], [], []
    for w in f["workflows"]:
        def evaluate(catalog):
            return inspect(catalog, w, f["inventory"], f["at"])
        a, b = evaluate(old), evaluate(new)
        for r in b["routes"].values():
            for reason in r["unresolved"]:
                unresolved.add((reason, f["owners"][reason]))
        if a == b:
            continue
        key = [w["repo"], w["workflow"]]
        changes.append(dict(scope=key, effective=a, proposed=b))
        if a["routes"] and not b["routes"]:
            orphaned.append(key)
        for route, row in b["routes"].items():
            prior = a["routes"].get(route)
            if prior is None:
                exposure.append(key + [route])
            elif set(row["environments"]) - set(prior["environments"]):
                broader.append(key + [row["profile"], route])
    dependent = sorted(name for name, route in new["routes"].items()
                       if route.get("zone") and route["zone"] == f["remove_zone"])
    return dict(mode="offline preview", inventory_revision=f["inventory_revision"],
                effective_revision=old["revision"], proposed_revision=new["revision"],
                changes=changes, orphaned=orphaned, newly_reachable=exposure,
                isolation_expanded=broader, lost_zone_classes=dependent,
                lost_zone_count=len(dependent), unresolved_owners=sorted(unresolved),
                standing_holds=f["holds"],
                dispatch=False, registration=False)


if __name__ == "__main__":
    json.dump(review(json.load(sys.stdin)), sys.stdout, sort_keys=True, indent=2)
