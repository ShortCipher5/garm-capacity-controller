"""Synthetic minute-by-minute standby comparison. No ledger or service access."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
import sys
from zoneinfo import ZoneInfo

PHASES = ("busy", "cleanup", "startup", "idle", "unknown")


def bounded(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("integer outside fixture bounds")
    return value


def residency(rows, horizon, limits):
    """Union overlapping testimony for each charge. Only release closes it."""
    if len(rows) > 128 or len(limits) > 16:
        raise ValueError("too many obligations or limits")
    totals = Counter(dict.fromkeys(PHASES, 0))
    detail, reuse, censored = [], [], []
    unresolved = 0
    seen = set()
    for row in rows:
        if row["id"] in seen or len(row["events"]) > 128:
            raise ValueError("duplicate obligation or too many events")
        seen.add(row["id"])
        start = bounded(row["charged"], 0, horizon - 1)
        live = row.get("released") is None
        stop = horizon if live else bounded(row["released"], start, horizon)
        unresolved += live
        edges = defaultdict(Counter)
        edges[start]
        edges[stop]
        first = None
        for kind, a, b in row["events"]:
            if kind not in (*PHASES[:-1], "reuse"):
                raise ValueError("unknown phase")
            bounded(a, start, stop)
            if b is None:
                # An observation without an end cannot establish paid idle
                # or continued execution through the rest of the interval.
                continue
            bounded(b, a, stop)
            if kind == "reuse":
                if a < b:
                    first = min(a, first) if first is not None else a
                kind = "busy"
            edges[a][kind] += 1
            edges[b][kind] -= 1
        active, paid = Counter(), Counter()
        previous = start
        for at in sorted(edges):
            kind = next((k for k in PHASES if active[k]), "unknown")
            paid[kind] += at - previous
            active.update(edges[at])
            previous = at
        totals.update(paid)
        detail.append(dict(minutes=stop-start, paid=paid, unresolved=live))
        if first is not None:
            reuse.append(first-start)
        elif live:
            censored.append(stop-start)
    ages = []
    for limit in sorted(set(limits)):
        bounded(limit, 1, 43200)
        ages.append(dict(limit=limit, reused_before=sum(x < limit for x in reuse),
                         reused_at_or_after=sum(x >= limit for x in reuse),
                         censored_before=sum(x < limit for x in censored)))
    return dict(obligations=detail, charged=sum(totals.values()), phases=totals,
                unresolved=unresolved, samples=len(rows), first_reuse=len(reuse),
                right_censored=len(censored), closed_without_reuse=len(rows)-len(reuse)-len(censored),
                age_comparisons=ages)


def break_even(idle, arrivals, costs):
    if not costs or costs.get("idle") is None or costs.get("boot") is None:
        return dict(status="unknown costs")
    cheap, dear = costs["idle"]
    low, high = costs["boot"]
    bounded(cheap, 0, 1000000)
    bounded(dear, cheap, 1000000)
    bounded(low, 0, 1000000)
    bounded(high, low, 1000000)

    def needed(rate, benefit):
        return (idle * rate + benefit - 1) // benefit if benefit else None

    best, worst = needed(cheap, high), needed(dear, low)
    if not arrivals or best is None or best > arrivals:
        status = "no plausible break-even"
    elif worst is None or worst > arrivals:
        status = "cost sensitive"
    else:
        status = "possible within demand"
    return dict(status=status, minimum_hits=best, conservative_hits=worst)


def calendar(start, minutes, zone, windows):
    """Walk UTC once. Skip nonexistent local minutes and the second fold."""
    tz = ZoneInfo(zone)
    for key in ("weekday", "weekend"):
        begin, end = windows[key]
        bounded(begin, 0, 1439)
        bounded(end, begin, 1440)
    for i in range(minutes):
        local = (start + timedelta(minutes=i)).astimezone(tz)
        begin, end = windows["weekend" if local.weekday() >= 5 else "weekday"]
        yield local.fold == 0 and begin <= local.hour * 60 + local.minute < end


def tail(values):
    return sorted(values)[(95 * len(values)-1)//100] if values else None


def simulate(f, jobs, schedule, targets, slots):
    # All slots have the same declared shape. An original is either
    # preparing, waiting for transfer, executing or in synthetic cleanup.
    state = [None] * slots
    waits, queue = defaultdict(list), []
    hits = rejected = wasted = attempts = 0
    occupancy = Counter(dict.fromkeys(("free", "preparing", "prepared", "starting",
                                       "busy", "cleanup"), 0))
    units = f["size"]
    lead, boot, ttl = f["lead"], f["boot"], f["ttl"]
    arrivals = defaultdict(list)
    for at, team, duration in jobs:
        arrivals[at].append((at, team, duration))
    for minute, enabled in enumerate(schedule):
        for i, item in enumerate(state):
            if item is None:
                continue
            owner, ready, end = item
            if owner and (minute >= end or not enabled):
                wasted += 1
                # Only hypothetical slots have a fixed cleanup duration.
                state[i] = ("", minute, minute + f["cleanup"])
            elif not owner and minute >= end:
                state[i] = None
        queue.extend(arrivals[minute])
        waiting = []
        for at, team, duration in queue:
            prepared = [(x[1], i) for i, x in enumerate(state) if x and x[0] in (team, "*") and x[1] <= minute]
            if prepared:
                _, slot = min(prepared)
                hits += 1
                start = minute + boot
            elif None in state:
                slot = state.index(None)
                start = minute + lead + boot
            else:
                waiting.append((at, team, duration))
                continue
            waits[team].append(start-at)
            state[slot] = ("", start, start+duration+f["cleanup"])
        queue = waiting
        if enabled and not queue:
            for owner in targets:
                if any(x and x[0] == owner for x in state):
                    continue
                attempts += 1
                if None not in state:
                    rejected += 1
                    continue
                state[state.index(None)] = (owner, minute+lead, minute+lead+ttl)
        for item in state:
            if item is None:
                occupancy["free"] += 1
                continue
            owner, ready, end = item
            if owner:
                occupancy["preparing" if minute < ready else "prepared"] += 1
            elif minute < ready:
                occupancy["starting"] += 1
            elif minute < end - f["cleanup"]:
                occupancy["busy"] += 1
            else:
                occupancy["cleanup"] += 1
    idle = occupancy["prepared"]
    all_waits = [n for values in waits.values() for n in values]
    return dict(arrivals=len(jobs), modeled_starts=len(all_waits), waiting=len(queue),
                slot_minutes=occupancy, registered_minutes=occupancy["busy"],
                eligible_registered_idle_minutes=0,
                p95_wait=tail(all_waits), p95_by_team={team: tail(waits[team]) for team in f["teams"]},
                waiting_by_team=Counter(team for _, team, _ in queue),
                total_queue=sum(all_waits), hits=hits, unused_returns=wasted,
                still_preparing_or_idle=sum(1 for x in state if x and x[0]),
                candidates=attempts, rejected=rejected, idle_minutes=idle,
                idle_resource_minutes={k: idle * n for k, n in units.items()},
                economics=break_even(idle, len(jobs), f.get("costs")) if targets else None)


def review(f):
    if f["revision"] != "standby-v1" or f["zone"] not in ("UTC", "America/New_York", "Europe/London"):
        raise ValueError("unknown fixture or calendar")
    horizon = bounded(f["history_minutes"], 1, 43200)
    history = residency(f["obligations"], horizon, f["age_limits"])
    slots = bounded(f["slots"], 1, 32) - history["unresolved"]
    if slots < 0:
        raise ValueError("unresolved charges exceed fixture capacity")
    for key in ("lead", "boot", "ttl", "cleanup"):
        bounded(f[key], 1, 1440)
    if set(f["size"]) != {"millicpu", "ram_mib", "disk_mib"}:
        raise ValueError("expected homogeneous slot size")
    for units in f["size"].values():
        bounded(units, 1, 10000000)
    teams = f["teams"]
    if not 1 <= len(teams) <= 8 or len(set(teams)) != len(teams) or any(x not in list("ABCDEFGH") for x in teams):
        raise ValueError("expected unique synthetic team letters")
    if not 1 <= len(f["held_out"]) <= 8:
        raise ValueError("expected withheld traces")
    comparisons = []
    for trace in f["held_out"]:
        start = datetime.fromisoformat(trace["utc"])
        if start.tzinfo != timezone.utc or start.second or start.microsecond or not 2000 <= start.year <= 2100:
            raise ValueError("expected UTC minute")
        minutes = bounded(trace["minutes"], 1, 2880)
        schedule = list(calendar(start, minutes, f["zone"], f["windows"]))
        jobs = trace["jobs"]
        if len(jobs) > 128:
            raise ValueError("too many arrivals")
        for at, team, duration in jobs:
            bounded(at, 0, minutes-1)
            bounded(duration, 1, 1440)
            if team not in teams:
                raise ValueError("unrecognized team")
        policies = {}
        for name, targets in (("cold", []), ("global", ["*"]), ("protected", teams)):
            result = simulate(f, jobs, schedule, targets, slots)
            baseline = policies.get("cold", result)
            result["net_queue_minutes_saved"] = (baseline["total_queue"] - result["total_queue"]
                                                 if not baseline["waiting"] and not result["waiting"] else None)
            policies[name] = result
        comparisons.append(dict(utc=trace["utc"], scheduled_minutes=sum(schedule), policies=policies))
    return dict(revision=f["revision"], advisory_only=True, workflow_stock_minimum=0,
                observed_history=history, available_synthetic_slots=slots, projections=comparisons)


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise ValueError("fixture too large")
        print(json.dumps(review(json.loads(raw)), sort_keys=True, indent=2))
    except (TypeError, KeyError, ValueError, OverflowError, RecursionError):
        sys.exit("Invalid synthetic standby fixture")
