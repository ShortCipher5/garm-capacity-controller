"""Installed one-slot trial. No fixture, endpoint or command line overrides."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from http.client import HTTPException
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[2] / "qualification/guardeddir"))
from collect_pair import TAG, WORKFLOW, preflight, validated
from verify import API, BOUND, NoRedirect, decode, fetch, match_attempt_job, parse_time, positive_id
from run_acceptance import REQUIRED_BINARIES

ROOT = Path("/run/garm-qualification")
PROFILE = Path("/etc/garm-qualification/pair.json")
TEMPLATE = HERE.joinpath(WORKFLOW + ".template").read_bytes()
EMPTY = dict(jobs=0, instances=0, charges=0, registrations=0, reservations=0)
ONE = dict.fromkeys(EMPTY, 1)
CHECKS = ("writer", "stock", "actions_a", "actions_b", "host_a", "host_b",
          "signed_workflow_job", "exclusive_test_labels", "test_only", "independent_coordinator",
          "watchdog", "reconciled", "candidate_verified")


class Stop(Exception):
    """Only static reason codes can reach the summary."""


def need(condition, code):
    if not condition:
        raise Stop(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value, size=64):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]+", value) and len(value) == size and value != "0"*size


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def now():
    return datetime.now(timezone.utc)


def age(ts):
    return (now() - parse_time(ts)).total_seconds()


def profile(raw, expected, revision):
    need(pin(expected) and sha(raw) == expected, "profile_not_approved")
    p = decode(raw)
    need(pin(revision, 40) and revision == p["revision"] and pin(p["witness_key"])
         and pin(p["control_key"]) and p["control_key"] != p["witness_key"]
         and pin(p["build"]) and pin(p["checker"]) and p["lane"] == "controlled_test_lane"
         and set(p["binaries"]) == set(REQUIRED_BINARIES) and all(pin(x) for x in p["binaries"].values())
         and set(p["targets"]) == {"a", "b"} and positive_id(p["app_id"]), "candidate_not_approved")
    a, b = p["targets"].values()
    for t in (a, b):
        validated(t["repo"], t["sha"])
        need(positive_id(t["repo_id"])
             and positive_id(t["workflow_id"]) and t["ref"] == TAG and pin(t["identity"]) and pin(t["owner_public_key"])
             and pin(t["custodian_public_key"]) and re.fullmatch("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", t["boot"])
             and pin(t["boot"].replace("-", ""), 32) and len({t["owner_public_key"], t["custodian_public_key"], p["witness_key"], p["control_key"]}) == 4
             and all(isinstance(x, str) and x.strip() for x in (t["host"], t["pool"], p["group"], p["controller"])),
             "invalid_target")
    need(all(a[k] != b[k] for k in ("repo_id", "host", "identity", "pool", "boot"))
         and a["repo"].lower() != b["repo"].lower(), "targets_not_distinct")
    return p


def verify_signature(public, raw, signature):
    need(pin(signature, 128), "unsigned_observation")
    with tempfile.TemporaryDirectory() as tmp:
        key, msg, sig = (Path(tmp)/x for x in ("public", "message", "signature"))
        key.write_bytes(bytes.fromhex("302a300506032b6570032100" + public))
        msg.write_bytes(b"guarded-dir-pair-control/v1\0" + raw)
        sig.write_bytes(bytes.fromhex(signature))
        r = subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                            "-keyform", "DER", "-inkey", key, "-in", msg, "-sigfile", sig],
                           capture_output=True, timeout=5)
        need(r.returncode == 0, "invalid_observer_signature")


class Control:
    def __init__(self, p, case, scope):
        self.public, self.case, self.scope = p["control_key"], case, scope
        self.witness = p["witness_key"]
        self.transcript = hashlib.sha256()

    def __call__(self, op):
        req = dict(op=op, case=self.case, profile=self.scope, nonce=secrets.token_hex(32))
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(45)
            s.connect(str(ROOT/"control.sock"))
            _, uid, _ = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            need(uid == 0, "untrusted_control_peer")
            s.sendall(encode(req) + b"\n")
            with s.makefile("rb") as f:
                reply = decode(f.readline(BOUND+1))
        data = reply["data"]
        raw = encode(data)
        verify_signature(self.public, raw, reply["signature"])
        need(encode(data["request"]) == encode(req) and 0 <= age(data["at"]) <= 20,
             "stale_or_unbound_control")
        self.transcript.update(bytes.fromhex(reply["signature"]))
        need(data.get("inventory") != "blocked", "physical_inventory_not_reconciled")
        detail = data.get("reason")
        safe = {"observer_unavailable","trial_held","physical_inventory_not_reconciled_a",
                "physical_inventory_not_reconciled_b","insufficient_connection_lease",
                "scope_readiness_or_occupancy","revocation_unconfirmed","unexpected_installation",
                "unexpected_grant","issuer_failed","stale_observation","trial_hold_mismatch"}
        need(data["status"] == "ok", detail if detail in safe else "control_not_ready")
        proof = reply["observation"]
        verify_signature(self.witness, encode(proof["data"]), proof["signature"])
        observed = proof["data"]
        need(encode(observed["request"]) == encode(req) and 0 <= age(observed["at"]) <= 20
             and observed["status"] == "ok" and
             encode({k: v for k, v in data.items() if k not in ("grants", "token_hashes")}) == encode(observed),
             "unbound_independent_observation")
        # App installation tokens are transient. Never persist even a signed response.
        tokens = reply.get("tokens", {})
        need({k: sha(v.encode()) for k, v in tokens.items()} == data.get("token_hashes", {}),
             "credential_binding")
        return data, tokens


def ready(p, d, counts, seconds):
    need(0 <= age(d["at"]) <= 20, "stale_control")
    need(d.get("inventory") == "complete" and set(d["hosts"]) == {"a", "b"},
         "physical_inventory_not_reconciled")
    for slot, t in p["targets"].items():
        h = d["hosts"][slot]
        need(all(h[k] == t[k] for k in ("identity", "boot", "host")) and pin(h["inventory_sha256"])
             and h["reconciled"] is True and 0 <= age(h["at"]) <= 30,
             "physical_inventory_not_reconciled_" + slot)
    need(encode(d["installed"]) == encode(p) and all(d[k] is True for k in CHECKS)
         and d["old_trial"] is False and encode(d["limits"]) == encode(dict(shared=1, warm=0, idle=0))
         and encode(d["counts"]) == encode(counts), "scope_readiness_or_occupancy")
    need(-age(d["lease_until"]) >= seconds, "insufficient_connection_lease")


def dispatch(t, slot, case, token):
    # Exactly one HTTP attempt. Even a lost response is resolved by GET only.
    path = f"/repos/{t['repo']}/actions/workflows/{t['workflow_id']}/dispatches"
    req = Request(API+path, method="POST", data=encode(dict(ref=TAG, inputs=dict(case_id=case, slot=slot))),
                  headers={"Authorization": "Bearer "+token, "Content-Type": "application/json",
                           "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=10):
            pass
    except (URLError, OSError, HTTPException):
        pass


def observe(t, slot, case, get, opened, *, before_dispatch=False):
    repo, wf, commit = t["repo"], t["workflow_id"], t["sha"]
    listing = get(f"/repos/{repo}/actions/workflows/{wf}/runs?event=workflow_dispatch"
                  f"&head_sha={commit}&created=%3E%3D{opened}&per_page=100")
    rows = listing["workflow_runs"]
    need(type(listing["total_count"]) is int and listing["total_count"] == len(rows) <= 100,
         "incomplete_run_listing")
    title = f"garm-qual-{case}-{slot}"
    matches = [r["id"] for r in rows if r["display_title"] == title]
    if not matches:
        return None
    need(len(matches) == 1 and positive_id(matches[0]), "ambiguous_dispatch")
    need(not before_dispatch, "existing_case")
    stem = f"/repos/{repo}/actions/runs/{matches[0]}"
    run = get(stem)
    need(run["event"] == "workflow_dispatch" and run["head_branch"] == TAG and positive_id(run["workflow_id"]) and
         run["workflow_id"] == wf and run["display_title"] == title and
         parse_time(opened) <= parse_time(run["created_at"]) <= now(), "unexpected_run")
    jobs = get(stem+"/attempts/1/jobs?per_page=100")
    if jobs["total_count"] == 0 and jobs["jobs"] == []:
        need(run.get("status") != "completed", "run_ended_without_job")
        return None
    need(len(jobs["jobs"]) == 1, "unexpected_jobs")
    identity = dict(repo=repo, repo_id=t["repo_id"], run_head_sha=commit, run_id=matches[0],
                    attempt=1, job_id=jobs["jobs"][0]["id"])
    job = match_attempt_job(identity, run, lambda: jobs)
    need(job["name"] == "hold" and sorted(job["labels"]) == ["garm-qual-pair-"+slot, "self-hosted"],
         "wrong_workload")
    return {k: job[k] for k in ("run_id", "id", "runner_id", "status", "started_at", "completed_at", "conclusion")}


def binding(job):
    return dict(run_id=job["run_id"], job_id=job["id"], runner_id=job["runner_id"])


def active(d, a):
    target = d["installed"]["targets"]["a"]
    keys = ("host", "boot", "pool", "repo_id", "workflow_id")
    need(encode([d["placement"][k] for k in keys]) == encode([target[k] for k in keys])
         and positive_id(a["runner_id"]) and encode(d["assigned"]) == encode(binding(a))
         and pin(d["allocation"]) and pin(d["original"]) and d["new_registration"] is True
         and d["charged_slot"] == "a" and d["creates"] == ["a"], "a_not_exclusive")


def archived(p, case, d):
    # No remote path arguments. The independent observer publishes an immutable,
    # consistent SQLite backup outside the workspace. Never upload the backup.
    folder = ROOT/case
    checker = ROOT/"checkrelease"
    need(sha(checker.read_bytes()) == p["checker"], "checker_not_approved")
    witness = folder/"witness.json"
    raw = witness.read_bytes()
    need(len(raw) <= 32768 and sha(raw) == d["witness_sha256"] and pin(d["signature"], 128),
         "archive_not_bound")
    r = subprocess.run([checker, "--pair", folder/"snapshot.db", witness, p["revision"],
                        p["witness_key"], d["signature"]], capture_output=True, timeout=60)
    need(r.returncode == 0 and witness.read_bytes() == raw, "signed_release_verification_failed")
    return decode(raw), [decode(line) for line in r.stdout.splitlines()]


def verify_pair(p, jobs, held, queued, final, witness, rows, opened):
    need(len(rows) == len(witness["jobs"]) == 2 and witness["revision"] == p["revision"]
         and final["creates"] == ["a", "b"] and final["registrations"] == ["a", "b"]
         and final["continuous_custody"] is True and encode(final["peaks"]) == encode(ONE)
         and rows[0]["release_sequence"] < rows[1]["reserve_sequence"], "incomplete_exclusivity")
    result = []
    previous = parse_time(opened)
    for i, slot in enumerate("ab"):
        job, t, w, row = jobs[slot], p["targets"][slot], witness["jobs"][i], rows[i]
        e = final["events"][slot]
        want = dict(**binding(job), repository_id=t["repo_id"], workflow_id=t["workflow_id"], attempt=1)
        need(encode({k: w[k] for k in want}) == encode(want)
             and all(w["binding"][k] == t[k] for k in ("owner_public_key", "custodian_public_key"))
             and row["controller"] == p["controller"] and row["group"] == p["group"]
             and all(row[k] == t[k] for k in ("host", "pool", "boot"))
             and all(e[k] == row[k] for k in ("allocation", "original"))
             and encode(e["assigned"]) == encode(binding(job)), "archive_identity_mismatch")
        created, registered, retired = (parse_time(e[k]) for k in ("created", "registered", "retired"))
        started, completed = (parse_time(job[k]) for k in ("started_at", "completed_at"))
        released = datetime.fromisoformat(row["released_at"].replace("Z", "+00:00"))
        need(parse_time(row["started_at"]) == started and parse_time(row["completed_at"]) == completed,
             "ledger_execution_time_mismatch")
        need(previous < created <= registered <= started < completed <= retired <= released <= now()
             and row["release_sequence"] > row["reserve_sequence"] and pin(row["receipt"]),
             "retirement_or_provisioning_order")
        if i == 0:
            need(held["allocation"] == row["allocation"] and held["original"] == row["original"]
                 and started <= parse_time(held["at"]) < parse_time(queued["at"]) < completed,
                 "contention_not_proven")
        previous = released
        result.append(dict(slot=slot, **binding(job), host_sha256=sha(t["host"].encode()),
                           pool_sha256=sha(t["pool"].encode()), created=e["created"], registered=e["registered"],
                           started=job["started_at"], completed=job["completed_at"], retired=e["retired"],
                           **{k: row[k] for k in ("original", "allocation", "reserve_sequence",
                                                  "release_sequence", "receipt", "released_at")}))
    return result


def grant(d, tokens, slots, permission, used):
    need(set(tokens) == set(slots) and set(d["grants"]) == set(slots), "app_scope")
    for slot in slots:
        g = d["grants"][slot]
        need(encode(g["repositories"]) == encode([d["installed"]["targets"][slot]["repo_id"]])
             and g["app_id"] == d["installed"]["app_id"] and g["permission"] == permission
             and (1600 if permission == "observe" else 10) < -age(g["expires"]) <= (3600 if permission == "observe" else 300)
             and tokens[slot] and sha(tokens[slot].encode()) not in used, "app_scope")
        used.add(sha(tokens[slot].encode()))


def poll(fn):
    for _ in range(150):
        value = fn()
        if value is not None:
            return value
        time.sleep(4)
    raise Stop("observation_timeout")


def trial(p, case, control, report):
    d, reads = control("inspect")
    ready(p, d, EMPTY, 2100)
    used = set()
    grant(d, reads, "ab", "observe", used)
    opened = now().strftime("%Y-%m-%dT%H:%M:%SZ")
    report["opened"] = opened
    jobs = {}
    report["observed"] = {}

    def reader(slot):
        return lambda path: fetch(reads[slot], path)

    def validate(slot):
        t = p["targets"][slot]
        need(preflight(t["repo"], t["sha"], TEMPLATE, reader(slot)) == (t["repo_id"], t["workflow_id"]),
             "github_identity_changed")

    def read(slot, phase):
        j = observe(p["targets"][slot], slot, case, reader(slot), opened)
        if j is None:
            need(slot not in jobs, "job_disappeared")
            return None
        need(positive_id(j["run_id"]) and positive_id(j["id"]), "invalid_job")
        if slot in jobs:
            old = jobs[slot]
            need(all(j[k] == old[k] for k in ("id", "run_id"))
                 and (not old["runner_id"] or old["runner_id"] == j["runner_id"]), "job_changed")
        jobs[slot] = j
        report["observed"][slot] = dict(run_id=j["run_id"], job_id=j["id"])
        if phase == "in_progress" and j["status"] == phase:
            need(positive_id(j["runner_id"]) and j["started_at"] and not j["completed_at"] and
                 j["conclusion"] is None, "a_not_assigned")
        if phase == "queued":
            need(j["status"] == phase and type(j["runner_id"]) in (int, type(None))
                 and j["runner_id"] in (None, 0) and j["started_at"] is None and j["completed_at"] is None
                 and j["conclusion"] is None, "b_not_queued")
        elif j["status"] != phase:
            need(j["status"] in ("queued", "in_progress", "waiting", "pending"), "unexpected_job_state")
            return None
        elif phase == "completed":
            need(positive_id(j["runner_id"]) and j["conclusion"] == "success", "job_unsuccessful")
        return j

    for slot in "ab":
        validate(slot)
        need(observe(p["targets"][slot], slot, case, reader(slot), opened, before_dispatch=True) is None, "existing_case")
    for slot in "ab":
        validate(slot)
        armed, writes = control("arm_"+slot)
        ready(p, armed, EMPTY if slot == "a" else ONE, 1800 if slot == "a" else 1200)
        grant(armed, writes, slot, "dispatch", used)
        if slot == "b":
            held = armed
            active(held, jobs["a"])
        if slot == "b":
            need(read("a", "in_progress") is not None, "a_no_longer_active")
        need(0 <= age(armed["at"]) <= 10, "dispatch_authorization_expired")
        report["attempted"].append(slot)
        dispatch(p["targets"][slot], slot, case, writes.pop(slot))
        poll(lambda: read(slot, "in_progress" if slot == "a" else "queued"))
    queued, _ = control("contention")
    ready(p, queued, ONE, 900)
    active(queued, jobs["a"])
    need(queued["allocation"] == held["allocation"] and queued["original"] == held["original"]
         and encode(queued["unassigned"]) == encode(binding(jobs["b"]))
         and read("a", "in_progress") is not None, "a_not_held_during_queue")
    for slot in "ab":
        poll(lambda: read(slot, "completed"))

    def settled():
        d, _ = control("terminal")
        return None if d["settled"] is False else d

    final = poll(settled)
    ready(p, final, EMPTY, 120)
    need(final["settled"] is True, "unsettled")
    for slot in "ab":
        validate(slot)
        need(read(slot, "completed") is not None, "completion_changed")
    witness, rows = archived(p, case, final)
    report["jobs"] = verify_pair(p, jobs, held, queued, final, witness, rows, opened)
    report["contention"] = dict(owned=held["at"], queued=queued["at"], charged=queued["charged_slot"])
    report["snapshot_sha256"] = witness["snapshot_sha256"]
    report["witness_sha256"] = final["witness_sha256"]


def close(control, report):
    d, _ = control("close")
    need(all(d[k] is True for k in ("dispatch_stopped", "holds_restored", "tokens_revoked",
                                    "uncertain_charges_retained")), "cleanup_unconfirmed")
    report["cleanup"] = "controls_restored"
    if d.get("dispatch_reconciled") is not True or d["ownership"] != "clear" or encode(d["counts"]) != encode(EMPTY):
        report["cleanup"] = "operator_reconciliation_required"
        raise Stop("resources_unresolved")


def execute(p, case, control, report):
    report.update(attempted=[], cleanup="unconfirmed")
    try:
        trial(p, case, control, report)
    except Exception:
        # Preserve the first blocker even if the independent close fails.
        try:
            close(control, report)
        except Exception:
            pass
        raise
    close(control, report)


def interrupt(*_):
    raise Stop("interrupted")


def main():
    report = dict(claim="installed_one_slot_a_to_b", result="BLOCKED", cleanup="not_started")
    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGALRM, interrupt)
    signal.alarm(1500)
    control = None
    try:
        env = os.environ
        need(env["GITHUB_REF"] == "refs/heads/main" and env["GITHUB_RUN_ATTEMPT"] == "1"
             and env["GITHUB_EVENT_NAME"] == "workflow_dispatch" and env["GITHUB_RUN_ID"].isdigit(),
             "manual_main_first_attempt_only")
        scope = env["APPROVED_PROFILE_SHA256"]
        p = profile(PROFILE.read_bytes(), scope, env["REVIEWED_REVISION"])
        case = sha(("installed-pair/v1/"+env["GITHUB_REPOSITORY_ID"]+"/"+env["GITHUB_RUN_ID"]).encode())[:32]
        report.update(case=case, profile=scope, revision=p["revision"], build=p["build"])
        need(sha((ROOT/"checkrelease").read_bytes()) == p["checker"], "unapproved_verifier")
        control = Control(p, case, scope)
        if sys.argv[1:] == ["--close"]:
            close(control, report)
            return 0
        need(len(sys.argv) == 1, "unexpected_arguments")
        execute(p, case, control, report)
        report.update(result="PASS", reason="verified_pair_and_cleanup")
    except Exception as exc:
        if report.get("attempted"):
            report["result"] = "FAIL"
        report["reason"] = str(exc) if isinstance(exc, Stop) else (
            "private_profile_or_control_unavailable" if isinstance(exc, OSError) else "invalid_or_missing_evidence")
    finally:
        signal.alarm(0)
    if control:
        report["transcript_sha256"] = control.transcript.hexdigest()
    if sys.argv[1:] == ["--close"]:
        return 1
    raw = encode(report)
    with open("pair-receipt.json", "xb") as f:
        f.write(raw)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        print(f"### {report['result']} · installed A → B only\n\n"
              f"Reason `{report['reason']}` · cleanup `{report['cleanup']}`\n\n"
              f"Controller `{report.get('revision', 'unverified')}` · "
              f"case `{report.get('case', 'unopened')}`\n\n"
              f"Receipt SHA-256 `{sha(raw)}`\n\n"
              "No unattended A → B → A, fault recovery or production claim.", file=f)
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
