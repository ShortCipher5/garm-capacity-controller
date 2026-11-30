"""Dispatch exactly two disposable jobs and feed their verified identities to stock_pair."""
import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
import uuid
from urllib.error import URLError
from urllib.request import Request, ProxyHandler, build_opener

import stock_pair as witness
from verify import API, Invalid, NoRedirect, digest, fetch, positive_id, require

WORKFLOW = "garm-stock-pair.yml"
DISPOSABLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/garm-qual-[a-z0-9][a-z0-9-]{0,70}")
TAG = "garm-qual-reviewed"


def validated(repo, sha):
    require(isinstance(repo, str) and DISPOSABLE.fullmatch(repo) and digest(sha, 40),
            "need exact fixture repository owner/garm-qual-… and reviewed commit SHA")


def preflight(repo, sha, template, get):
    validated(repo, sha)
    info = get("/repos/" + repo)
    require(info.get("full_name") == repo and info.get("private") is True
            and not info.get("archived") and not info.get("fork"),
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


def send(repo, case_id, slot, secret):
    request = Request(API + f"/repos/{repo}/actions/workflows/{WORKFLOW}/dispatches",
                      method="POST", data=json.dumps({"ref": TAG, "inputs": {
                          "case_id": case_id, "slot": slot}}).encode(),
                      headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json",
                               "Accept": "application/vnd.github+json", "User-Agent": "garm-stock-pair-fixture",
                               "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=10) as response:
            require(response.status in (200, 204), "dispatch not acknowledged; never automatically retry")
    except (OSError, URLError):
        raise Invalid("dispatch outcome unknown; inspect printed case ID; do not redispatch") from None


def discovery(repo, sha, case_id, slot, get):
    base = f"/repos/{repo}/actions"
    doc = get(f"{base}/workflows/{WORKFLOW}/runs?event=workflow_dispatch&head_sha={sha}&per_page=100")
    runs = doc.get("workflow_runs")
    require(isinstance(runs, list), "invalid workflow run listing")
    matches = [r for r in runs if r.get("display_title") == f"garm-qual-{case_id}-{slot}"]
    if not matches:
        return None
    require(len(matches) == 1, "duplicate correlated runs; cannot select a winner")
    r = matches[0]
    run = r.get("id")
    require(positive_id(run) and r.get("head_sha") == sha and r.get("run_attempt") == 1
            and r.get("event") == "workflow_dispatch" and (r.get("repository") or {}).get("full_name") == repo,
            "correlated run identity, revision, or original attempt mismatch")
    jobs = get(f"{base}/runs/{run}/attempts/1/jobs?per_page=100")
    if jobs.get("total_count") == 0 and jobs.get("jobs") == []:
        return None
    rows = jobs.get("jobs")
    require(jobs.get("total_count") == 1 and isinstance(rows, list) and len(rows) == 1,
            "expected exactly one fixture job")
    j = rows[0]
    require(j.get("name") == "hold" and j.get("head_sha") == sha and j.get("run_id") == run
            and positive_id(j.get("id")) and set(j.get("labels") or []) == {"self-hosted", f"garm-qual-pair-{slot}"},
            "wrong fixture job or placement labels")
    return witness.Job(repo, run, 1, j["id"])


def prepare(project, targets, template, case_id, get, dispatch, inventory, sleep=time.sleep, now=time.monotonic):
    require(witness.PROJECT.fullmatch(project) and len(targets) == 2
            and targets[0][0].lower() != targets[1][0].lower(), "two repositories and a disposable project required")
    for repo, sha in targets:
        preflight(repo, sha, template, get)
    require(inventory() is None, "hard-capped project must initially be empty")
    result = []
    for slot, (repo, sha) in zip("ab", targets):
        # Recheck the tag before each POST; never dispatch a replacement on timeout.
        preflight(repo, sha, template, get)
        dispatch(repo, case_id, slot)
        end = now() + 240
        while now() < end:
            job = discovery(repo, sha, case_id, slot, get)
            if job is not None:
                state = job.read(get)
                require(state["head_sha"] == sha, "fixture job revision changed")
                if slot == "b":
                    require(state["status"] == "queued", "B was not observed queued on its original attempt")
                    result.append(job)
                    break
                require(state["status"] != "completed", "A completed before B dispatch")
                if state["status"] == "in_progress":
                    physical = inventory()
                    if physical and physical[3] and physical[0] == state["runner_name"]:
                        result.append(job)
                        break
            sleep(2)
        else:
            raise Invalid("timed out finding exact job/guest; no replacement will be dispatched")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--project", required=True)
    p.add_argument("--dispatch-two-disposable-jobs", action="store_true", required=True)
    for slot in "ab":
        p.add_argument("--repo-" + slot, required=True)
        p.add_argument("--sha-" + slot, required=True)
    a = p.parse_args()
    try:
        read = os.environ.get("GARM_RECOVERY_ACTIONS_READ_TOKEN", "")
        write = os.environ.get("GARM_QUAL_DISPATCH_TOKEN", "")
        require(read and write and read != write, "supply separate read and disposable dispatch credentials")
        case = uuid.uuid4().hex
        template = Path(__file__).with_name(WORKFLOW + ".template").read_bytes()
        print(f"Disposable fixture case {case}; template sha256 {hashlib.sha256(template).hexdigest()}", file=sys.stderr, flush=True)
        jobs = prepare(a.project, [(a.repo_a, a.sha_a), (a.repo_b, a.sha_b)], template, case,
                       lambda path: fetch(read, path), lambda repo, key, slot: send(repo, key, slot, write),
                       lambda: witness.inventory(a.project, witness.incus))
        args = ["--project", a.project, "--timeout", "900", "--interval", "2"]
        for slot, job in zip("ab", jobs):
            args.extend(["--repo-" + slot, job.repo, "--run-" + slot, str(job.run),
                         "--attempt-" + slot, "1", "--job-" + slot, str(job.job)])
        return witness.main(args)
    except (Invalid, OSError) as e:
        print("INCONCLUSIVE:", str(e) if isinstance(e, Invalid) else "fixture unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
