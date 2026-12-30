"""Offline maintenance rehearsal. All time fields are minutes in one fixture."""
import json
import sys


def replacements(hosts, moves, budget):
    # Keep the cheapest assignment for each set of covered moves. Each
    # host contributes once, using a distinct lane for every assigned move.
    if len(hosts) > 12 or len(moves) > 12:
        raise ValueError("split the rehearsal into bounded racks")
    if any(type(n) is not int or n < 0 for n in budget.values()):
        raise ValueError("invalid residual budget")
    for m in moves:
        if not m["need"] or any(type(n) is not int or n <= 0 for n in m["need"].values()):
            raise ValueError("invalid move")
    if any(sum(m["need"].get(k, 0) for m in moves) > budget.get(k, 0)
           for k in set().union(*(m["need"] for m in moves))):
        return None
    best = {0: (0, {})}
    for name, host in sorted(hosts.items()):
        lanes = host.get("lanes", 1)
        if type(lanes) is not int or lanes < 0:
            raise ValueError("invalid lane count")
        allowed = sum(1 << i for i, m in enumerate(moves) if m["route"] in host["routes"])
        options = {}
        mask = allowed
        while mask:
            if mask.bit_count() <= lanes:
                ids = [i for i in range(len(moves)) if mask & (1 << i)]
                if all(sum(moves[i]["need"].get(k, 0) for i in ids) <= host["free"].get(k, 0)
                       for k in budget):
                    options[mask] = {str(i): name for i in ids}
            mask = (mask - 1) & allowed
        for used, (cost, assignment) in list(best.items()):
            rest = allowed & ~used
            while rest:
                target = used | rest
                if rest in options and (target not in best or best[target][0] > cost + 1):
                    best[target] = cost + 1, {**assignment, **options[rest]}
                rest = (rest - 1) & (allowed & ~used)
    return best.get((1 << len(moves)) - 1, (0, None))[1]


def review(f):
    hosts, initial, current = f["hosts"], f["review"], f["current"]
    paused = set().union(*map(set, f["requests"]))
    if not paused <= hosts.keys():
        raise ValueError("unknown host")
    outages = {h for h, x in hosts.items() if x.get("state") != "available"}
    groups = {}
    for group, limit in f["limits"].items():
        members = {h for h, x in hosts.items() if group in x["groups"]}
        before = limit - len(members & outages)
        groups[group] = dict(before=before, remaining=before - len((paused - outages) & members))
    if any(not x["groups"] or not set(x["groups"]) <= groups.keys() for x in hosts.values()):
        raise ValueError("missing disruption group")
    available = {h: hosts[h] for h in hosts.keys() - paused - outages}
    stale = initial != current or current.get("complete") is not True
    if any(type(s["revision"]) is not int or s["revision"] < 1 for s in (initial, current)):
        raise ValueError("invalid inventory revision")
    obligations = set()
    identities = {}
    for snapshot in (initial, current):
        charges = snapshot["charges"]
        if not isinstance(charges, list) or any(not isinstance(c, str) or not c for c in charges) or len(set(charges)) != len(charges):
            raise ValueError("unique original charge identities required")
        obligations.update(charges)
        seen = set()
        for runner in snapshot["runners"]:
            identity, host = runner["id"], runner["host"]
            if not identity or identity in seen or host not in hosts or identities.setdefault(identity, host) != host:
                raise ValueError("ambiguous runner incarnation")
            seen.add(identity)
    # Retain prior identities on both disappearance and a missing return.
    tracked = {r["id"]: r for r in initial["runners"] if r["host"] in paused}
    fresh = current.get("complete") is True and current["revision"] > initial["revision"]
    uncertain = set()
    for r in current["runners"]:
        if r["host"] not in paused:
            continue
        prior = tracked.get(r["id"])
        if not fresh and prior and prior.get("job") and prior != r:
            # An ambiguous update cannot shorten a known obligation.
            uncertain.add(r["id"])
            continue
        tracked[r["id"]] = r
    for identity in current["retired"] if fresh else []:
        if identity in tracked and not any(r["id"] == identity for r in current["runners"]):
            del tracked[identity]
    running = [r for r in tracked.values() if r.get("job")]
    missing = [r["id"] for r in running if r.get("remaining") is None]
    windows = []
    for start in f["starts"]:
        jobs = [j for j in f["demand"] if start <= j["at"] < start + f["length"]]
        windows.append(dict(start=start, arrivals=len(jobs), heavy=sum(j["heavy"] for j in jobs),
                            covered=sum(j.get("minutes") is not None for j in jobs),
                            known_minutes=sum(j.get("minutes") or 0 for j in jobs)))
    steps, stop = [], False
    for host in f["order"]:
        r = f["return_checks"].get(host, {})
        holds = [k for k in ("local", "route", "fleet", "inventory") if r.get(k) is not True]
        state = "deferred" if stop else "held" if holds else "verified"
        steps.append(dict(host=host, state=state, holds=holds))
        stop |= bool(holds)
    match = replacements(available, f["moves"], f["budget"])
    return dict(simulation=True, grants_paused=True, inventory=initial["revision"],
                stale=stale, groups=groups, replacements=match,
                minimum_hosts=len(set(match.values())) if match is not None else None,
                proposal_blocked=stale or match is None or any(g["remaining"] < 0 for g in groups.values()),
                conflicting_assignments=sorted(uncertain),
                registered=sorted(tracked), idle=[r["id"] for r in tracked.values() if not r.get("job")],
                running=[r["job"] for r in running], unknown_duration=missing,
                drain_lower_bound=max((r.get("remaining") or 0 for r in running), default=0),
                guaranteed_finish=None, retained_charges=len(obligations),
                windows=windows, independent_return_replay=steps)


if __name__ == "__main__":
    json.dump(review(json.load(sys.stdin)), sys.stdout, sort_keys=True, indent=2)
