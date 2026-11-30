"""Read-only installed witness. Run on a disposable, local, single-host Incus project."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import sys
import time
import uuid

from verify import Invalid, digest, fetch, parse_time, positive_id, require

REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")
PROJECT = re.compile(r"garm-qual-[a-z0-9][a-z0-9-]{0,39}")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}")
STATES = ("queued", "in_progress", "completed")


@dataclass(frozen=True)
class Job:
    repo: str
    run: int
    attempt: int
    job: int

    def validate(self):
        require(REPO.fullmatch(self.repo) and all(positive_id(v) for v in (self.run, self.attempt, self.job)),
                "invalid configured repository or numeric job identity")

    def read(self, get):
        # The attempt-specific endpoint is authoritative even on API versions that
        # omit run_attempt from each job. A one-job fixture must not be paginated.
        response = get(f"/repos/{self.repo}/actions/runs/{self.run}/attempts/{self.attempt}/jobs?per_page=100")
        require(isinstance(response, dict) and type(response.get("total_count")) is int
                and response["total_count"] == 1 and isinstance(response.get("jobs"), list)
                and len(response["jobs"]) == 1, "expected one exact job in the disposable attempt")
        j = response["jobs"][0]
        require(isinstance(j, dict) and all(positive_id(j.get(k)) and j[k] == v for k, v in
                (("id", self.job), ("run_id", self.run))) and ("run_attempt" not in j or
                (positive_id(j["run_attempt"]) and j["run_attempt"] == self.attempt)),
                "wrong GitHub job, run, or attempt")
        require(j.get("run_url") == f"https://api.github.com/repos/{self.repo}/actions/runs/{self.run}"
                and digest(j.get("head_sha"), 40), "wrong GitHub repository or revision")
        status = j.get("status")
        require(status in STATES, "unexpected GitHub job state")
        if status == "queued":
            require(not j.get("runner_id") and not j.get("runner_name") and not j.get("conclusion"),
                    "queued job already assigned or concluded")
        else:
            require(positive_id(j.get("runner_id")) and isinstance(j.get("runner_name"), str) and
                    NAME.fullmatch(j["runner_name"]), "missing GitHub runner identity")
            start = parse_time(j.get("started_at"))
            if status == "completed":
                require(j.get("conclusion") == "success" and parse_time(j.get("completed_at")) >= start,
                        "job did not complete successfully")
            else:
                require(j.get("conclusion") is None and j.get("completed_at") is None,
                        "in-progress job already concluded")
        keys = ("id", "run_id", "head_sha", "status", "runner_id", "runner_name",
                "started_at", "completed_at", "conclusion")
        return {"run_attempt": self.attempt, **{k: j.get(k) for k in keys}}


def canonical_uuid(value):
    try:
        parsed = uuid.UUID(value) if isinstance(value, str) else None
    except ValueError:
        parsed = None
    require(parsed and parsed.int and str(parsed) == value, "invalid Incus incarnation")
    return value


def inventory(project, query):
    p = query(f"/1.0/projects/{project}")
    require(isinstance(p, dict) and p.get("name") == project and isinstance(p.get("config"), dict),
            "project identity not confirmed")
    cfg = p["config"]
    aggregate = cfg.get("limits.instances") == "1"
    containers_only = cfg.get("limits.containers") == "1" and cfg.get("limits.virtual-machines") == "0"
    require(aggregate or (containers_only and "limits.instances" not in cfg),
            "project hard cap of one not confirmed")
    rows = query(f"/1.0/instances?project={project}&recursion=1")
    require(isinstance(rows, list) and len(rows) <= 1, "physical inventory absent or above one")
    if not rows:
        return None
    i = rows[0]
    require(isinstance(i, dict) and i.get("project") == project and isinstance(i.get("name"), str)
            and NAME.fullmatch(i["name"]) and isinstance(i.get("config"), dict)
            and isinstance(i.get("status"), str), "invalid scoped instance")
    if containers_only:
        require(i.get("type") == "container", "instance type conflicts with zero-VM fixture")
    return (i["name"], canonical_uuid(i["config"].get("volatile.uuid")),
            canonical_uuid(i["config"].get("volatile.uuid.generation")), i["status"] == "Running")


def incus(path):
    # Explicit local remote; never forward the Actions credential to a host subprocess.
    env = {k: os.environ[k] for k in ("HOME", "PATH", "LANG") if k in os.environ}
    try:
        proc = subprocess.run(["incus", "query", "local:" + path], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, env=env)
        require(proc.returncode == 0 and len(proc.stdout) <= 4 * 1024 * 1024, "Incus read unavailable")
        return json.loads(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        raise Invalid("Incus read unavailable") from None


class Witness:
    def __init__(self):
        self.phase = 0
        self.peaks = 0
        self.samples = 0
        self.instances = {}
        self.previous = {}
        self.seen = set()

    def step(self, a, b, before, after):
        self.peaks = max(self.peaks, int(before is not None), int(after is not None))
        self.samples += 1
        self.seen.update(i[:3] for i in (before, after) if i is not None)
        require(len(self.seen) <= 2, "unexpected third physical incarnation in sampled inventory")
        for slot, j in (("a", a), ("b", b)):
            old = self.previous.get(slot)
            if old:
                require(old["head_sha"] == j["head_sha"] and STATES.index(old["status"]) <= STATES.index(j["status"]),
                        "GitHub revision or job state regressed")
                if old["status"] != "queued":
                    require(all(j[k] == old[k] for k in ("runner_id", "runner_name", "started_at")),
                            "GitHub runner or execution start changed")
            self.previous[slot] = j

        if self.phase == 0:
            require(b["status"] == "queued" and a["status"] != "completed",
                    "missed the original A-running B-queued overlap")
            if a["status"] == "in_progress" and before == after and before and before[3] and before[0] == a["runner_name"]:
                self.instances["a"] = before[:3]
                self.phase = 1
                return "a_running_b_queued"
        elif self.phase == 1:
            require(b["status"] != "completed", "missed live B execution; use a longer disposable job")
            if b["status"] == "in_progress" and a["status"] == "completed":
                require(parse_time(a["completed_at"]) <= parse_time(b["started_at"]),
                        "B started before A completed")
                require(b["runner_id"] != a["runner_id"], "unexpected reuse of A registration")
                if before == after and before and before[3] and before[0] == b["runner_name"]:
                    require(before[1] != self.instances["a"][1] and before[2] != self.instances["a"][2],
                            "B not observed on a distinct physical incarnation")
                    self.instances["b"] = before[:3]
                    self.phase = 2
                    return "a_completed_original_b_running"
        elif self.phase == 2:
            if any(i is not None and i[:3] != self.instances["b"] for i in (before, after)):
                raise Invalid("unexpected incarnation during B completion or cleanup")
            if b["status"] == "completed" and before is None and after is None:
                self.phase = 3
                return "original_b_completed_project_empty"
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    for role in ("a", "b"):
        parser.add_argument("--repo-" + role, required=True)
        for field in ("run", "attempt", "job"):
            parser.add_argument("--" + field + "-" + role, type=int, required=True)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--interval", type=int, default=5)
    args = parser.parse_args(argv)
    try:
        a, b = (Job(*(getattr(args, key + "_" + r) for key in ("repo", "run", "attempt", "job"))) for r in "ab")
        a.validate()
        b.validate()
        require(a.repo.lower() != b.repo.lower() and a.job != b.job and a.run != b.run,
                "two distinct repositories and exact runs/jobs required")
        require(PROJECT.fullmatch(args.project) and 10 <= args.timeout <= 3600 and 2 <= args.interval <= 30,
                "invalid disposable project, timeout, or interval")
        token = os.environ.get("GARM_RECOVERY_ACTIONS_READ_TOKEN", "")
        require(re.fullmatch(r"[A-Za-z0-9_.-]{8,256}", token), "missing Actions read-only token")
        deadline = time.monotonic() + args.timeout
        w = Witness()
        while time.monotonic() < deadline:
            before = inventory(args.project, incus)
            aj, bj = a.read(lambda path: fetch(token, path)), b.read(lambda path: fetch(token, path))
            after = inventory(args.project, incus)
            require(time.monotonic() <= deadline, "observation deadline expired")
            stage = w.step(aj, bj, before, after)
            if stage:
                # Never serialize whole Incus responses (cloud-init can contain secrets).
                print(json.dumps({"observed": stage, "utc": datetime.now(timezone.utc).isoformat(),
                                  "project": args.project, "repo_a": a.repo, "repo_b": b.repo,
                                  "a": aj, "b": bj, "physical_incarnations": w.instances,
                                  "samples": w.samples, "peak_sampled_instances": w.peaks}), flush=True)
            if w.phase == 3:
                print("OBSERVED: same queued job succeeded, distinct runner incarnations, project sampled empty. "
                      "This is not proof of plugin denial/retry, continuous inventory, or release qualification.",
                      file=sys.stderr)
                return 0
            time.sleep(min(args.interval, max(deadline - time.monotonic(), 0)))
        raise Invalid("timed out before all three installed observations")
    except (Invalid, OSError) as exc:
        print(f"INCONCLUSIVE: {exc}" if isinstance(exc, Invalid) else "INCONCLUSIVE: observation failed",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
