"""Local orchestration checks with no live authority or network."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import installed_pair as q

CLOCK = datetime(2026, 1, 1, tzinfo=timezone.utc)
CASE = "f"*32


def at(seconds):
    return (CLOCK+timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def h(v):
    return q.sha(str(v).encode())


class Pair(unittest.TestCase):
    def setUp(self):
        self.p = dict(controller="controller", group="group", revision="1"*40, lane="controlled_test_lane",
                      binaries={s: h(s) for s in q.REQUIRED_BINARIES}, app_id=33,
                      control_key=h("control"), checker=h("checker"), build=h("build"), witness_key=h("observer"), targets={})
        self.events, self.rows = {}, []
        self.witness = dict(revision=self.p["revision"], jobs=[], snapshot_sha256=h("backup"))
        for i, slot in enumerate("ab"):
            t = dict(repo="example/garm-qual-"+slot, repo_id=10+i, workflow_id=20+i, ref=q.TAG,
                     sha=slot*40, host="host-"+slot, identity=h(slot), pool="pool-"+slot,
                     boot=slot*8+"-1234-1234-1234-123456789abc", owner_public_key=h("owner"+slot),
                     custodian_public_key=h("storage"+slot))
            self.p["targets"][slot] = t
            bind = dict(run_id=40+i, job_id=50+i, runner_id=60+i)
            self.witness["jobs"].append(dict(**bind, binding=t, repository_id=10+i, workflow_id=20+i, attempt=1))
            row = dict(controller="controller", group="group", host=t["host"], pool=t["pool"], boot=t["boot"],
                       started_at=at(3+i*10), completed_at=at(8+i*10),
                       allocation=h(70+i), original=h(80+i), reserve_sequence=2*i+1,
                       release_sequence=2*i+2, receipt=h(i), released_at=at(10+10*i))
            self.rows.append(row)
            self.events[slot] = dict(created=at(1+10*i), registered=at(2+10*i), retired=at(9+10*i),
                                     original=row["original"], allocation=row["allocation"], assigned=bind)
        self.report, self.ops = {}, []
        self.data = dict(installed=self.p, inventory="complete", lease_until=at(3000), old_trial=False,
                         limits=dict(shared=1, warm=0, idle=0), counts=q.EMPTY,
                         hosts={s: dict(t, inventory_sha256=h(s), at=at(0), reconciled=True)
                                for s, t in self.p["targets"].items()}, **dict.fromkeys(q.CHECKS, True))
        self.clock = 0
        self.edit = lambda op, d: None
        self.early = False

    def observe(self, t, slot, case, get, opened, **kwargs):
        if "arm_a" not in self.ops:
            return None
        i = int(slot == "b")
        done = self.clock >= 7
        waiting = i and not done and not self.early
        job = dict(id=50+i, run_id=40+i, runner_id=None if waiting else 60+i,
                   started_at=None if waiting else at(3+i*10), completed_at=at(8+10*i) if done else None,
                   conclusion="success" if done else None,
                   status="completed" if done else "queued" if waiting else "in_progress")
        if slot == "a" and "contention" in self.ops:
            self.clock = 21
        return job

    def control(self, op):
        self.ops.append(op)
        d = deepcopy(self.data)
        d["at"] = at(self.clock)
        d["placement"] = self.p["targets"]["a"]
        tokens = {}
        if op in ("inspect", "arm_a", "arm_b"):
            read = op == "inspect"
            slots = "ab" if read else op[-1]
            tokens = {s: ("read" if read else "write")+s for s in slots}
            d["grants"] = {s: dict(repositories=[self.p["targets"][s]["repo_id"]], app_id=33,
                                   expires=at(3000 if read else 60), permission="observe" if read else "dispatch")
                           for s in slots}
        if op in ("arm_b", "contention"):
            self.clock = 4 if op == "arm_b" else 6
            d.update(counts=q.ONE, creates=["a"], assigned=self.events["a"]["assigned"], new_registration=True,
                     charged_slot="a", at=at(self.clock), allocation=h(70), original=h(80),
                     unassigned=dict(run_id=41, job_id=51, runner_id=None))
        if op == "terminal":
            d.update(settled=True, events=self.events, creates=["a","b"], registrations=["a","b"],
                     continuous_custody=True, peaks=q.ONE, witness_sha256=h("w"))
        if op == "close":
            d.update(dispatch_reconciled=True, holds_restored=True, tokens_revoked=True, dispatch_stopped=True,
                     uncertain_charges_retained=True, ownership="clear")
        self.edit(op, d)
        return d, tokens

    def exercise(self):
        raw = q.encode(self.p)
        p = q.profile(raw, q.sha(raw), self.p["revision"])
        def validate(repo, *_):
            t = p["targets"][repo[-1]]
            return t["repo_id"], t["workflow_id"]
        with patch.object(q, "now", lambda: CLOCK+timedelta(seconds=self.clock)), \
             patch.object(q, "preflight", validate), patch.object(q, "observe", self.observe), \
             patch.object(q, "archived", lambda *args: (self.witness, self.rows)), \
             patch.object(q, "build_opener") as opener:
            self.post = opener.return_value.open
            self.post.side_effect = TimeoutError  # lost acknowledgements
            q.execute(p, CASE, self.control, self.report)

    def test_complete_lost_response_pair(self):
        self.exercise()
        self.assertEqual(self.post.call_count, 2)
        self.assertEqual([j["job_id"] for j in self.report["jobs"]], [50, 51])
        self.assertEqual(self.ops, ["inspect","arm_a","arm_b","contention","terminal","close"])
        self.assertNotIn("example", str(self.report))

    def test_preflight_blocks_without_dispatch(self):
        for change in (lambda d: d["hosts"]["b"].update(at=at(-31)),
                       lambda d: d["hosts"]["a"].update(host="wrong"),
                       lambda d: d["hosts"]["a"].update(boot="different"),
                       lambda d: d["installed"]["targets"]["b"].update(repo_id=42),
                       lambda d: d["installed"]["targets"]["a"].update(sha="f"*40),
                       lambda d: d.update(lease_until=at(2099)),
                       lambda d: d.update(old_trial=True),
                       lambda d: d.update(signed_workflow_job=False),
                       lambda d: d.update(counts=dict(q.EMPTY, charges=1))):
            self.edit = lambda op, d: change(d) if op == "inspect" else None
            with self.assertRaises(q.Stop):
                self.exercise()
            self.post.assert_not_called()
            self.assertEqual(self.ops[-1], "close")

    def test_attempt_readback_identity(self):
        t = self.p["targets"]["b"]
        info = dict(full_name=t["repo"], id=t["repo_id"])
        run = dict(id=41, workflow_id=21, head_branch=q.TAG, head_sha=t["sha"], run_attempt=1,
                   repository=info, head_repository=info, event="workflow_dispatch",
                   created_at=at(5), display_title=f"garm-qual-{CASE}-b")
        job = dict(id=51, run_id=41, run_attempt=1, head_sha=t["sha"], runner_id=None,
                   labels=["self-hosted", "garm-qual-pair-b"], name="hold", status="queued",
                   started_at=None, completed_at=None, conclusion=None)

        def read():
            replies = iter([dict(total_count=1, workflow_runs=[run]), run, dict(total_count=1, jobs=[job])])
            with patch.object(q, "now", lambda: CLOCK+timedelta(seconds=20)):
                return q.observe(t, "b", CASE, lambda _: next(replies), at(0))

        self.assertEqual(read()["id"], 51)
        for obj, key, value in [(run, "head_branch", "main"), (run, "workflow_id", 22),
                                (run, "head_sha", "c"*40), (info, "id", 100),
                                (job, "run_attempt", 2), (job, "labels", ["other"])]:
            old, obj[key] = obj[key], value
            with self.assertRaises((q.Stop, ValueError)):
                read()
            obj[key] = old

    def test_existing_case_before_job_materializes(self):
        row = dict(display_title=f"garm-qual-{CASE}-a", id=123)
        with self.assertRaisesRegex(q.Stop, "existing_case"):
            q.observe(self.p["targets"]["a"],"a",CASE,
                lambda _:dict(total_count=1,workflow_runs=[row]),at(0),before_dispatch=True)

    def test_missing_dispatch_reconciliation(self):
        self.edit = lambda op,d: d.update(dispatch_reconciled=False) if op=="close" else None
        self.assertRaisesRegex(q.Stop,"resources_unresolved",self.exercise)
        self.assertEqual(self.report["cleanup"],"operator_reconciliation_required")

    def test_duplicate_readback(self):
        row = dict(display_title=f"garm-qual-{CASE}-a", id=123)
        with self.assertRaisesRegex(q.Stop, "ambiguous"):
            q.observe(self.p["targets"]["a"], "a", CASE,
                      lambda _: dict(total_count=2, workflow_runs=[row, row]), at(0))

    def test_early_b(self):
        self.early = True
        with self.assertRaisesRegex(q.Stop, "b_not_queued"):
            self.exercise()

    def test_disagreeing_ledger_clock(self):
        self.rows[1]["started_at"] = at(14)
        with self.assertRaisesRegex(q.Stop, "ledger_execution_time"):
            self.exercise()

    def test_missing_retirement(self):
        self.events["b"]["retired"] = at(12)
        with self.assertRaisesRegex(q.Stop, "retirement"):
            self.exercise()

    def test_missing_release(self):
        self.rows.pop()
        with self.assertRaisesRegex(q.Stop, "incomplete"):
            self.exercise()

    def test_early_creation(self):
        self.events["b"]["created"] = at(10)
        with self.assertRaisesRegex(q.Stop, "order"):
            self.exercise()

    def test_cancellation_with_uncertain_charge(self):
        def cancel(op, d):
            if op == "arm_b":
                q.interrupt()
            if op == "close":
                d.update(ownership="unknown", counts=q.ONE)
        self.edit = cancel
        with self.assertRaisesRegex(q.Stop, "interrupted"):
            self.exercise()
        self.assertEqual(self.post.call_count, 1)
        self.assertEqual(self.ops[-1], "close")
        self.assertEqual(self.report["cleanup"], "operator_reconciliation_required")

    def test_no_success_on_failed_revoke(self):
        self.edit = lambda op, d: d.update(tokens_revoked=False) if op == "close" else None
        with self.assertRaisesRegex(q.Stop, "cleanup"):
            self.exercise()

    def test_signed_observation(self):
        with tempfile.TemporaryDirectory() as tmp:
            key, msg = Path(tmp)/"key", Path(tmp)/"message"
            subprocess.check_call(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key])
            pub = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])[-32:]
            msg.write_bytes(b"guarded-dir-pair-control/v1\0hello")
            sig = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", msg])
            q.verify_signature(pub.hex(), b"hello", sig.hex())
            with self.assertRaises(q.Stop):
                q.verify_signature(pub.hex(), b"changed", sig.hex())
