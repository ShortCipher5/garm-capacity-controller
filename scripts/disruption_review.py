"""Offline maintenance rehearsal. All time fields are minutes in one fixture."""
from itertools import combinations
import json
import sys


def replacements(hosts, moves, budget):
    # Each move needs a distinct lane. Enumerate host subsets in size order,
    # then match the most constrained move first under all shared budgets.
    if len(hosts) > 12 or len(moves) > 12:
        raise ValueError("split the rehearsal into bounded racks")
    candidates = [[h for h in sorted(hosts) if m["route"] in hosts[h]["routes"]
                   and all(hosts[h]["free"].get(k, 0) >= n for k, n in m["need"].items())]
                  for m in moves]
    if any(sum(m["need"].get(k, 0) for m in moves) > budget.get(k, 0)
           for k in set().union(*(m["need"] for m in moves))):
        return None
    order = sorted(range(len(moves)), key=lambda i: len(candidates[i]))
    for subset in combinations(sorted(hosts), len(moves)):
        dead = set()

        def match(free):
            if not free:
                return {}
            if free in dead:
                return None
            i = order[len(order) - len(free)]
            for h in candidates[i]:
                if h in free:
                    rest = match(free - {h})
                    if rest is not None:
                        return {str(i): h, **rest}
            dead.add(free)
            return None

        result = match(frozenset(subset))
        if result is not None:
            return result
    return None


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
    stale = initial != current or not current.get("complete")
    # Retain prior identities on both disappearance and a missing return.
    tracked = {r["id"]: r for r in initial["runners"] if r["host"] in paused}
    for r in current["runners"]:
        if r["host"] in paused:
            tracked[r["id"]] = r
    for identity in current["retired"] if current.get("complete") else []:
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
                proposal_blocked=stale or match is None or any(g["remaining"] < 0 for g in groups.values()),
                registered=sorted(tracked), idle=[r["id"] for r in tracked.values() if not r.get("job")],
                running=[r["job"] for r in running], unknown_duration=missing,
                drain_lower_bound=max((r.get("remaining") or 0 for r in running), default=0),
                guaranteed_finish=None, retained_charges=max(initial["charges"], current["charges"]),
                windows=windows, independent_return_replay=steps)


if __name__ == "__main__":
    json.dump(review(json.load(sys.stdin)), sys.stdout, sort_keys=True, indent=2)
