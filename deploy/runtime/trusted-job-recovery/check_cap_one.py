"""Offline evidence consistency check for one fixed-pool cap-one canary.

Takes only already collected, independently reviewed files. It never dispatches
jobs, contacts GitHub/GARM/Incus, changes a pool, or observes/releases a slot.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import re
import sys

from check_turnover import JOB_KEYS, snapshot
from verify import Invalid, decode, digest, load_file, parse_time, positive_id, require

FIELDS = {"schema", "scope_digest", "preflight_capture_sha256", "incus_version",
          "stock_version", "workflow_id", "canary_label", "opened_at", "expires_at",
          "active_job", "queued_job", "active_before", "queued", "active_after",
          "project_sample"}
QUEUED_KEYS = JOB_KEYS - {"expected_runner_id"}
SAMPLE_KEYS = {"scope_digest", "observed_at", "allocated_instances", "active_registration"}
MAX_WINDOW = timedelta(minutes=10)
MAX_BRACKET = timedelta(seconds=20)


def exact_keys(value, keys):
    return isinstance(value, dict) and set(value) == keys


def checked_digest(value):
    return digest(value, 64) and value != "0" * 64


def check(raw, reviewed_bundle, reviewed_capture, now):
    require(checked_digest(reviewed_bundle) and checked_digest(reviewed_capture)
            and hashlib.sha256(raw).hexdigest() == reviewed_bundle, "reviewed capture mismatch")
    data = decode(raw)
    require(exact_keys(data, FIELDS) and data["schema"] == "isolated-fixed-cap-one-trace/v1"
            and data["incus_version"] == "7.0.2" and data["stock_version"] == "v0.2.2"
            and checked_digest(data["scope_digest"])
            and data["preflight_capture_sha256"] == reviewed_capture
            and positive_id(data["workflow_id"]), "unsupported reviewed canary scope")
    label = data["canary_label"]
    require(isinstance(label, str) and re.fullmatch(r"garm-cap-one-[a-z0-9]{12,32}", label),
            "expected unique fixture label")
    opened, expires = parse_time(data["opened_at"]), parse_time(data["expires_at"])
    require(opened <= now < expires and timedelta(0) < expires - opened <= MAX_WINDOW,
            "outside reviewed canary time")
    a, b = data["active_job"], data["queued_job"]
    require(exact_keys(a, JOB_KEYS) and exact_keys(b, QUEUED_KEYS), "invalid canary job identities")
    for v in (a, b):
        require(all(positive_id(v[key]) for key in ("repo_id", "run_id", "attempt", "job_id"))
                and isinstance(v["repo"], str)
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", v["repo"])
                and digest(v["run_head_sha"], 40) and v["run_head_sha"] != "0" * 40,
                "invalid fixed workflow identity")
    require(a["repo"] == b["repo"] and a["repo_id"] == b["repo_id"]
            and a["run_head_sha"] == b["run_head_sha"] and a["run_id"] != b["run_id"]
            and a["job_id"] != b["job_id"] and positive_id(a["expected_runner_id"]),
            "requires distinct runs of one reviewed fixture")
    for observed in (data["active_before"], data["queued"], data["active_after"]):
        require(isinstance(observed, dict) and isinstance(observed.get("run"), dict)
                and positive_id(observed["run"].get("workflow_id"))
                and observed["run"]["workflow_id"] == data["workflow_id"]
                and isinstance(observed.get("attempt_jobs"), dict)
                and type(observed["attempt_jobs"].get("total_count")) is int
                and observed["attempt_jobs"]["total_count"] == 1, "not the exact one-job fixture")
    a1, t1 = snapshot(a, data["active_before"])
    b1, tq = snapshot(b, data["queued"])
    a2, t2 = snapshot(a, data["active_after"])
    created_a1 = parse_time(data["active_before"]["run"].get("created_at"))
    created_b = parse_time(data["queued"]["run"].get("created_at"))
    created_a2 = parse_time(data["active_after"]["run"].get("created_at"))
    require(opened <= created_a1 <= t1 and opened <= created_b <= tq
            and opened <= created_a2 <= t2 and created_a1 == created_a2,
            "workflow run creation is outside the approved observation or changed")
    for job in (a1, b1, a2):
        tags = job.get("labels")
        require(isinstance(tags, list) and len(tags) == 2 and "self-hosted" in tags and label in tags,
                "job is not pinned to the exact canary label")
    for job in (a1, a2):
        require(job.get("status") == "in_progress" and positive_id(job.get("runner_id"))
                and job["runner_id"] == a["expected_runner_id"]
                and {"completed_at", "conclusion"} <= job.keys()
                and job["completed_at"] is None and job["conclusion"] is None,
                "active canary was not assigned to the reviewed registration")
    start = parse_time(a1.get("started_at"))
    require(created_a1 <= start and start == parse_time(a2.get("started_at")),
            "active job started before its run or its start changed")
    require({"runner_id", "completed_at", "conclusion"} <= b1.keys()
            and b1.get("status") == "queued" and b1["completed_at"] is None
            and b1["conclusion"] is None and type(b1["runner_id"]) in (type(None), int)
            and b1["runner_id"] in (None, 0), "second job was not queued and unassigned")
    sample = data["project_sample"]
    require(exact_keys(sample, SAMPLE_KEYS) and sample["scope_digest"] == data["scope_digest"]
            and type(sample["allocated_instances"]) is int and sample["allocated_instances"] == 1
            and positive_id(sample["active_registration"])
            and sample["active_registration"] == a["expected_runner_id"], "project sample scope or charge disagrees")
    ts = parse_time(sample["observed_at"])
    require(opened < start <= t1 < tq < t2 <= now and t1 < ts < t2
            and t2 - t1 <= MAX_BRACKET and now - t2 <= MAX_BRACKET,
            "missing contemporaneous contention bracket")


def main(argv=None, now=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle", required=True)
    p.add_argument("--reviewed-bundle-sha256", required=True)
    p.add_argument("--reviewed-capture-sha256", required=True)
    args = p.parse_args(argv)
    try:
        check(load_file(args.bundle), args.reviewed_bundle_sha256, args.reviewed_capture_sha256,
              now if now is not None else datetime.now(timezone.utc))
    except (Invalid, OSError):
        print("BLOCKED: fixed-pool contention evidence unavailable or inconsistent", file=sys.stderr)
        return 1
    print("CONSISTENT: one reported allocation and a second queued job in the reviewed interval; "
          "owner custody, enforcement, teardown and rollout are NOT established")
    return 0


if __name__ == "__main__":
    sys.exit(main())
