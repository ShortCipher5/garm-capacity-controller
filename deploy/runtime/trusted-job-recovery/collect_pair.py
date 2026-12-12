"""Collect one bounded GitHub observation for the offline turnover verifier."""
import argparse
import base64
import binascii
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys

from verify import Invalid, digest, fetch, match_attempt_job, parse_time, positive_id, require

WORKFLOW = "garm-stock-pair.yml"
DISPOSABLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/garm-qual-[a-z0-9][a-z0-9-]{0,70}")
TAG = "garm-qual-reviewed"


def validated(repo, sha):
    require(isinstance(repo, str) and DISPOSABLE.fullmatch(repo) and digest(sha, 40)
            and sha != "0" * 40,
            "need exact fixture repository owner/garm-qual-… and reviewed commit SHA")


def preflight(repo, sha, template, get):
    validated(repo, sha)
    info = get("/repos/" + repo)
    require(info.get("full_name") == repo and info.get("private") is True
            and info.get("archived") is False and info.get("fork") is False,
            "expected an active private non-fork disposable repository")
    workflow = get(f"/repos/{repo}/actions/workflows/{WORKFLOW}")
    require(workflow.get("state") == "active" and workflow.get("path") == ".github/workflows/" + WORKFLOW,
            "expected enabled fixture workflow on default branch")
    tag = get(f"/repos/{repo}/git/ref/tags/{TAG}")
    obj = tag.get("object") or {}
    require(tag.get("ref") == "refs/tags/" + TAG and obj.get("type") == "commit"
            and obj.get("sha") == sha, "reviewed lightweight tag does not match expected SHA")
    raw = get(f"/repos/{repo}/contents/.github/workflows/{WORKFLOW}?ref={sha}")
    require(raw.get("type") == "file" and raw.get("encoding") == "base64"
            and isinstance(raw.get("content"), str), "workflow not found at reviewed commit")
    try:
        actual = base64.b64decode("".join(raw["content"].split()), validate=True)
    except (ValueError, binascii.Error):
        raise Invalid("invalid workflow source encoding") from None
    require(actual == template, "installed workflow differs from shipped fixture")
    require(positive_id(info.get("id")) and positive_id(workflow.get("id")),
            "repository or workflow identity unavailable")
    return info["id"], workflow["id"]


def collect(repo, sha, case, slot, run_id, phase, get):
    require(re.fullmatch("[a-f0-9]{32}", case) and slot in ("a", "b")
            and positive_id(run_id) and phase in ("queued", "completed")
            and (phase != "queued" or slot == "b"), "invalid case, slot or phase")
    template = Path(__file__).with_name("garm-stock-pair.yml.template").read_bytes()
    repo_id, workflow_id = preflight(repo, sha, template, get)
    title = f"garm-qual-{case}-{slot}"
    listing = get(f"/repos/{repo}/actions/workflows/{workflow_id}/runs"
                  f"?event=workflow_dispatch&head_sha={sha}&per_page=100")
    runs = listing.get("workflow_runs")
    require(isinstance(runs, list) and positive_id(listing.get("total_count"))
            and len(runs) == listing["total_count"] <= 100
            and all(isinstance(row, dict) and positive_id(row.get("id")) for row in runs)
            and [row["id"] for row in runs if row.get("display_title") == title] == [run_id],
            "missing, ambiguous or incomplete run correlation")
    stem = f"/repos/{repo}/actions/runs/{run_id}"
    run = get(stem)
    require(run.get("display_title") == title
            and run.get("event") == "workflow_dispatch"
            and positive_id(run.get("workflow_id")) and run["workflow_id"] == workflow_id
            and run.get("head_branch") == TAG, "unexpected workflow, ref or case")
    jobs = get(stem + "/attempts/1/jobs?per_page=100")
    rows = jobs.get("jobs")
    require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict),
            "expected exactly one fixture job")
    identity = dict(repo=repo, repo_id=repo_id, run_head_sha=sha,
                    run_id=run_id, attempt=1, job_id=rows[0].get("id"))
    job = match_attempt_job(identity, run, lambda: jobs)
    labels = job.get("labels")
    require(job.get("name") == "hold" and isinstance(labels, list) and len(labels) == 2
            and "self-hosted" in labels and f"garm-qual-pair-{slot}" in labels
            and job.get("status") == phase, "unexpected job, labels or phase")
    observed = datetime.now(timezone.utc)
    if phase == "queued":
        require({"runner_id", "conclusion", "completed_at"} <= job.keys()
                and type(job["runner_id"]) in (type(None), int)
                and job.get("runner_name") in ("", None)
                and job["runner_id"] in (0, None) and job["completed_at"] is None
                and job["conclusion"] is None, "job already assigned")
    else:
        require(positive_id(job.get("runner_id")) and job.get("conclusion") == "success"
                and parse_time(job.get("started_at")) <= parse_time(job.get("completed_at")) <= observed, "missing successful assignment")
    # Preserve only the fields consumed by check_turnover plus reviewed identities.
    captured = {k: run[k] for k in ("id", "run_attempt", "head_sha", "workflow_id", "display_title")}
    for key in ("repository", "head_repository"):
        captured[key] = {"full_name": repo, "id": repo_id}
    record = {k: job.get(k) for k in ("id", "run_id", "run_attempt", "head_sha", "status",
                                     "runner_id", "started_at", "completed_at", "conclusion", "labels")}
    return {"run": captured, "attempt_jobs": {"total_count": 1, "jobs": [record]},
            "observed_at": observed.isoformat().replace("+00:00", "Z")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "sha", "case", "slot", "phase", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--run-id", required=True, type=int)
    args = parser.parse_args()
    try:
        token = os.environ.get("GARM_RECOVERY_ACTIONS_READ_TOKEN", "")
        require(re.fullmatch(r"[A-Za-z0-9_.-]{8,256}", token), "missing scoped read token")
        snapshot = collect(args.repo, args.sha, args.case, args.slot, args.run_id, args.phase,
                           lambda path: fetch(token, path))
        with os.fdopen(os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as out:
            json.dump(snapshot, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
    except (OSError, Invalid, AttributeError, TypeError, KeyError):
        print("BLOCKED: verify reviewed inputs, exact attempt, phase and fresh output path", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
