"""Offline consistency check of the two GitHub jobs in a reviewed shared-slot trial."""
import argparse
from datetime import datetime, timezone
import hashlib
import re
import sys

from verify import (Invalid, decode, digest, load_file, match_attempt_job, parse_time,
                    positive_id, require, validate_evidence)

BUNDLE_KEYS = {"schema", "waiting_policy", "retiring_binding", "waiting_initial",
               "waiting_final", "retiring_final"}
JOB_KEYS = {"repo", "repo_id", "run_id", "attempt", "run_head_sha", "job_id",
            "expected_runner_id"}
BIND_KEYS = JOB_KEYS | {"scope_digest", "retired_reservation_digest"}
SNAPSHOT_KEYS = {"run", "attempt_jobs", "observed_at"}


def snapshot(identity, captured):
    require(isinstance(captured, dict) and set(captured) == SNAPSHOT_KEYS,
            "invalid captured attempt")
    return (match_attempt_job(identity, captured["run"], lambda: captured["attempt_jobs"]),
            parse_time(captured["observed_at"]))


def completed(identity, captured, now):
    job, observed = snapshot(identity, captured)
    require(job.get("status") == "completed" and job.get("conclusion") == "success",
            "did not observe successful job completion")
    require(positive_id(job.get("runner_id")) and job["runner_id"] == identity["expected_runner_id"],
            "completed job registration mismatch")
    start, end = parse_time(job.get("started_at")), parse_time(job.get("completed_at"))
    require(start <= end <= observed <= now, "invalid completion observation order")
    return start, end


def check_pair(bundle, case):
    require(digest(case, 32), "invalid reviewed case")
    for field, slot in (("waiting_initial", "b"), ("waiting_final", "b"), ("retiring_final", "a")):
        captured = bundle[field]
        run = captured["run"]
        jobs = captured["attempt_jobs"]["jobs"]
        labels = jobs[0].get("labels")
        require(run["run_attempt"] == 1 and positive_id(run.get("workflow_id"))
                and run.get("display_title") == f"garm-qual-{case}-{slot}"
                and len(jobs) == 1 and isinstance(labels, list) and len(labels) == 2
                and "self-hosted" in labels and f"garm-qual-pair-{slot}" in labels,
                "wrong case, attempt or placement labels")
    require(bundle["waiting_initial"]["run"]["workflow_id"] == bundle["waiting_final"]["run"]["workflow_id"],
            "waiting workflow changed")


def check(bundle_raw, receipt_raw, reviewed_bundle_sha256, now, pair_case=None):
    require(digest(reviewed_bundle_sha256, 64) and
            hashlib.sha256(bundle_raw).hexdigest() == reviewed_bundle_sha256,
            "reviewed bundle digest mismatch")
    bundle = decode(bundle_raw)
    require(set(bundle) == BUNDLE_KEYS and bundle["schema"] == "two-repository-turnover-v1",
            "invalid turnover bundle")
    wait, prior = bundle["waiting_policy"], bundle["retiring_binding"]
    require(isinstance(wait, dict) and isinstance(prior, dict) and set(prior) == BIND_KEYS,
            "invalid identity inputs")
    released, deadline = validate_evidence(wait, receipt_raw, now)
    receipt = decode(receipt_raw)
    require(prior["scope_digest"] == wait["scope_digest"] and
            prior["retired_reservation_digest"] == receipt["retired_reservation_digest"],
            "retiring binding differs from reviewed scope or reservation")
    require(all(positive_id(prior[k]) for k in ("repo_id", "run_id", "attempt", "job_id",
                                               "expected_runner_id")) and
            digest(prior["run_head_sha"], 40), "invalid original job binding")
    # Treat display names as ancillary: stable numeric IDs must differ as well.
    require(isinstance(prior["repo"], str) and
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", prior["repo"])
            and prior["repo"].lower() != wait["repo"].lower() and prior["repo_id"] != wait["repo_id"]
            and prior["expected_runner_id"] != wait["expected_runner_id"],
            "requires two distinct repositories and registrations")
    queued, observed = snapshot(wait, bundle["waiting_initial"])
    require({"runner_id", "completed_at", "conclusion"} <= set(queued) and queued.get("status") == "queued" and queued.get("conclusion") is None and
            queued.get("completed_at") is None and type(queued.get("runner_id")) in (type(None), int)
            and queued.get("runner_id") in (None, 0), "original waiting job not observed unassigned and queued")
    # GitHub may set started_at to a placeholder on a queued record. Only positive
    # execution states and a numeric assigned runner establish actual execution.
    started_a, ended_a = completed(prior, bundle["retiring_final"], now)
    started_b, _ = completed(wait, bundle["waiting_final"], now)
    if pair_case is not None:
        check_pair(bundle, pair_case)
    blocked_at = parse_time(receipt["queued_at"])
    require(parse_time(wait["declared_at"]) < started_a <= observed and started_a <= blocked_at
            and max(blocked_at, observed) < ended_a < released < started_b <= deadline,
            "not a competing queue followed by ordered post-release turnover")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--receipt", required=True)
    parser.add_argument("--reviewed-bundle-sha256", required=True)
    parser.add_argument("--pair-case", help="Require the same reviewed disposable pair case and exact slots")
    args = parser.parse_args()
    try:
        check(load_file(args.bundle), load_file(args.receipt), args.reviewed_bundle_sha256,
              datetime.now(timezone.utc), args.pair_case)
    except Invalid as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("BLOCKED: cannot read reviewed files", file=sys.stderr)
        return 1
    print("CONSISTENT: two reviewed job observations match the turnover sequence; "
          "capacity enforcement, receipt authenticity and installed qualification are NOT established")
    return 0


if __name__ == "__main__":
    sys.exit(main())
