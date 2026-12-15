"""Linux, private pilot broker. This role never obtains writer or host authority."""
from datetime import timedelta
import fcntl
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import installed_pair as q
import pair_issuer

PRIVATE = Path("/etc/garm-qualification/private")
STATE = Path("/var/lib/garm-pair")
MAIL = STATE/"observer"
# State transitions serialize under one process lock. Ambiguous attempts close.
NEXT = {"inspect": ("arm_a",), "arm_a": ("arm_b",), "arm_b": ("contention",),
        "contention": ("terminal",), "terminal": ("terminal",), "verified": (), "closing": ()}


def utc(seconds=0):
    return (q.now()+timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def publish(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(q.encode(data))
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def sign(data):
    with tempfile.TemporaryDirectory() as tmp:
        message = Path(tmp)/"data"
        message.write_bytes(b"guarded-dir-pair-control/v1\0"+q.encode(data))
        result = subprocess.run(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin",
                                 "-inkey", PRIVATE/"control.pem", "-in", message],
                                capture_output=True, timeout=3, check=True)
        return result.stdout.hex()


def observe(req):
    # A separate custodian must publish measured, independently signed proof.
    # Never copy profile expectations into an observation.
    publish(MAIL/"request.json", req)
    end = time.monotonic()+12
    while time.monotonic() < end:
        try:
            with (MAIL/"response.json").open("rb") as f:
                proof = q.decode(f.read(q.BOUND+1))
            if proof["data"]["request"] == req:
                return proof
        except FileNotFoundError:
            pass
        time.sleep(.1)
    raise q.Stop("observer_unavailable")


def physical(data, profile):
    # Re-open the actual authenticated envelope, not a rendered dashboard.
    checker = q.ROOT/"checkrelease"
    q.need(q.sha(checker.read_bytes()) == profile["checker"], "unapproved_verifier")
    challenges = []
    for slot in "ab":
        code = "physical_inventory_not_reconciled_"+slot
        h = data["hosts"][slot]
        try:
            with (MAIL/(data["request"]["nonce"]+"-"+slot+".json")).open("rb") as stream:
                raw = stream.read(q.BOUND+1)
            q.need(q.sha(raw) == h["inventory_sha256"], code)
            q.decode(raw)  # includes duplicate-key rejection
            r = subprocess.run([checker, "--pair-inventory"], input=raw,
                               capture_output=True, timeout=3, check=True)
            row = q.decode(r.stdout)
            nonce = row.pop("challenge")
            q.need(q.pin(nonce), code)
            expected = {k:h[k] for k in ("host","identity","boot")}
            if slot == "a" and data["request"]["op"] in ("arm_b","contention"):
                expected.update(allocation=data["allocation"],pool=profile["targets"]["a"]["pool"],
                                controller=profile["controller"],group=profile["group"])
            q.need(row == expected,code)
            challenges.append(nonce)
        except Exception:
            raise q.Stop(code) from None
    return challenges


class Broker:
    def __init__(self, db, profile, scope):
        self.p, self.scope = profile, scope
        self.db = sqlite3.connect(db, isolation_level=None)
        self.db.executescript("""
          PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS trials(
            id TEXT PRIMARY KEY, profile TEXT NOT NULL, phase TEXT NOT NULL,
            deadline REAL NOT NULL, unknown_until REAL NOT NULL DEFAULT 0);
          CREATE UNIQUE INDEX IF NOT EXISTS exclusive ON trials((1)) WHERE phase!='closed';
          CREATE TABLE IF NOT EXISTS holds(id TEXT PRIMARY KEY, digest TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS receipts(nonce TEXT PRIMARY KEY, signed BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS grants(
            digest TEXT PRIMARY KEY, token TEXT NOT NULL, revoke_at REAL NOT NULL, expiry REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS challenges(nonce TEXT PRIMARY KEY);
          PRAGMA secure_delete=ON;
        """)
        self.live_until = 0
        self.retry_close = 0

    def active(self):
        return self.db.execute("SELECT id,profile,phase,deadline,unknown_until FROM trials WHERE phase!='closed'").fetchone()

    def revoke(self, all_grants=False):
        for digest, token, due, expiry in self.db.execute("SELECT * FROM grants").fetchall():
            if not all_grants and due > time.time():
                continue
            try:
                if time.time() < expiry:
                    pair_issuer.revoke(token)
                self.db.execute("DELETE FROM grants WHERE digest=?", (digest,))
            except Exception:
                continue  # retry through watchdog, never declare successful cleanup
        return not self.db.execute("SELECT 1 FROM grants WHERE revoke_at<=? OR ?", (time.time(), all_grants)).fetchone()

    def tick(self):
        current = self.active()
        if not current:
            return
        case, scope, phase, deadline, _ = current
        if (phase == "closing" or time.time() >= deadline or time.monotonic() >= self.live_until
                or not self.revoke()):
            if phase=="closing" and time.monotonic()<self.retry_close:
                return
            self.retry_close = time.monotonic()+30
            self.handle(dict(case=case, profile=scope, op="close", nonce=secrets.token_hex(32)))

    def closing(self, case):
        self.db.execute("UPDATE trials SET phase='closing' WHERE id=? AND phase!='closed'", (case,))
        self.revoke(True)

    def handle(self, req):
        q.need(set(req) == {"case","nonce","op","profile"} and q.pin(req["case"], 32)
               and q.pin(req["nonce"]) and req["profile"] == self.scope, "invalid_request")
        case, op = req["case"], req["op"]
        current = self.active()
        if op == "inspect":
            q.need(current is None, "trial_held")
            self.db.execute("INSERT INTO trials VALUES(?,?,'inspect',?,0)", (case,self.scope,time.time()+1500))
            self.live_until = time.monotonic()+1500
        elif op == "close":
            # Idempotent for a previously verified close. Never close another trial.
            q.need(self.db.execute("SELECT 1 FROM trials WHERE id=? AND profile=?", (case,self.scope)).fetchone()
                   and (not current or current[0] == case), "not_owner")
            self.closing(case)
        else:
            q.need(current and current[:2] == (case,self.scope) and op in NEXT[current[2]]
                   and current[3] > time.time() and self.live_until > time.monotonic(), "invalid_transition")
            self.db.execute("UPDATE trials SET phase=? WHERE id=?", (op,case))
        try:
            return self.perform(req)
        except Exception:
            self.closing(case)
            raise

    def perform(self, req):
        op, case = req["op"], req["case"]
        proof = observe(req)
        original = proof["data"]
        q.verify_signature(self.p["witness_key"], q.encode(original), proof["signature"])
        q.need(q.encode(original["request"]) == q.encode(req) and 0 <= q.age(original["at"]) <= 20
               and not ({"grants","token_hashes","tokens"} & original.keys()), "invalid_observation")
        self.db.execute("INSERT INTO receipts VALUES(?,?)", (req["nonce"],q.encode(proof)))
        q.need(original.get("inventory") != "blocked", "physical_inventory_not_reconciled")
        q.need(original["status"] == "ok", "control_not_ready")
        data, tokens = dict(original), {}
        prior = self.db.execute("SELECT digest FROM holds WHERE id=?", (case,)).fetchone()
        if op == "inspect":
            q.need(q.pin(data["prior_holds_sha256"]), "trial_hold_mismatch")
            self.db.execute("INSERT INTO holds VALUES(?,?)",(case,data["prior_holds_sha256"]))
        elif prior:
            key = "restored_holds_sha256" if op=="close" else "prior_holds_sha256"
            q.need(data.get(key)==prior[0], "trial_hold_mismatch")
        else:
            q.need(op=="close" and data.get("no_hold_change") is True, "trial_hold_mismatch")
        if op == "close":
            active = self.active()
            q.need(not self.db.execute("SELECT 1 FROM grants").fetchone()
                   and (not active or active[4] <= time.time()), "revocation_unconfirmed")
            try:
                q.close(lambda _: (data, {}), {})
                q.ready(self.p,data,q.EMPTY,0)
                for nonce in physical(data,self.p):
                    self.db.execute("INSERT INTO challenges VALUES(?)",(nonce,))
            except q.Stop as exc:
                if str(exc) != "resources_unresolved":
                    raise
                # Deliver the observed hold to the coordinator without unlocking.
                return dict(data=data, observation=proof, signature=sign(data))
        elif op != "terminal" or data["settled"] is not False:
            counts = q.ONE if op in ("arm_b","contention") else q.EMPTY
            seconds = dict(inspect=2100, arm_a=1800, arm_b=1200, contention=900, terminal=120)[op]
            q.ready(self.p, data, counts, seconds)
            if op in ("arm_b","contention"):
                a = data["assigned"]
                q.need(all(q.positive_id(a[k]) for k in ("job_id","run_id","runner_id")), "missing_assignment")
                q.active(data, dict(id=a["job_id"],run_id=a["run_id"],runner_id=a["runner_id"]))
            for nonce in physical(data, self.p):
                try:
                    self.db.execute("INSERT INTO challenges VALUES(?)",(nonce,))
                except sqlite3.IntegrityError:
                    raise q.Stop("physical_inventory_not_reconciled") from None
            if op in ("inspect","arm_a","arm_b"):
                permission = "observe" if op == "inspect" else "dispatch"
                data.update(grants={}, token_hashes={})
                for slot in ("ab" if op == "inspect" else op[-1]):
                    # Persist uncertainty before contacting the issuer. A lost
                    # mint reply holds every subsequent trial through expiry.
                    self.db.execute("UPDATE trials SET unknown_until=? WHERE id=?", (time.time()+3700,case))
                    def remember(token):
                        stamp = time.time()
                        self.db.execute("INSERT INTO grants VALUES(?,?,?,?)",
                                        (q.sha(token.encode()), token, stamp+(1650 if op=="inspect" else 180), stamp+3700))
                    token, expires = pair_issuer.issue(self.p, slot, permission, remember)
                    self.db.execute("UPDATE trials SET unknown_until=0 WHERE id=?", (case,))
                    data["grants"][slot] = dict(permission=permission, app_id=self.p["app_id"],
                        repositories=[self.p["targets"][slot]["repo_id"]],
                        expires=expires if op=="inspect" else utc(180))
                    tokens[slot] = token
                    data["token_hashes"][slot] = q.sha(token.encode())
                q.grant(data, tokens, data["grants"], permission, set())
                q.ready(self.p, data, counts, seconds)
        q.need(0 <= q.age(data["at"]) <= (10 if op.startswith("arm_") else 20), "stale_observation")
        if op != "close":
            q.need(time.monotonic() < self.live_until and time.time()<self.active()[3], "expired")
        result = dict(data=data, observation=proof, signature=sign(data), tokens=tokens)
        # Audit signed metadata only. Never write bearer values into receipts.
        self.db.execute("UPDATE receipts SET signed=? WHERE nonce=?",
                        (q.encode({k:v for k,v in result.items() if k!="tokens"}),req["nonce"]))
        if op=="close" or op=="terminal" and data["settled"] is True:
            self.db.execute("UPDATE trials SET phase=? WHERE id=?", ("closed" if op=="close" else "verified",case))
        return result


def serve_one(conn, broker, uid):
    conn.settimeout(4)
    _, peer, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if peer != uid:
        return
    with conn.makefile("rb") as f:
        raw = f.readline(1025)
    if len(raw)>1024 or not raw.endswith(b"\n"):
        return
    req = q.decode(raw)
    try:
        reply = broker.handle(req)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, q.Stop) else "control_not_ready"
        data = dict(request=req, status="blocked", at=utc(), reason=reason)
        if reason.startswith("physical_inventory_not_reconciled"):
            data["inventory"] = "blocked"
        reply = dict(data=data, signature=sign(data))
    response = q.encode(reply)+b"\n"
    q.need(len(response) <= q.BOUND, "oversize")
    conn.sendall(response)


def main():
    q.need(os.geteuid()==0 and len(sys.argv)==1, "private_service_only")
    os.umask(0o077)
    for path in (PRIVATE, STATE, MAIL, q.ROOT, PRIVATE/"broker.json", PRIVATE/"control.pem", pair_issuer.KEY):
        stat = path.lstat()
        q.need(stat.st_uid==0 and not path.is_symlink() and not stat.st_mode & (0o077 if path!=q.ROOT else 0o022),
               "private_permissions_required")
    config = q.decode((PRIVATE/"broker.json").read_bytes())
    uid, gid, scope = config["uid"], config["gid"], config["profile"]
    q.need(q.positive_id(uid) and q.positive_id(gid), "invalid_peer")
    p = q.profile(q.PROFILE.read_bytes(), scope, config["revision"])
    q.verify_signature(p["control_key"],q.encode(dict(start=True)),sign(dict(start=True)))
    lock = (STATE/"lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    broker = Broker(STATE/"control.db", p, scope)
    path = q.ROOT/"control.sock"
    if path.is_socket():
        path.unlink()
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(str(path))
        os.chown(path,0,gid)
        os.chmod(path,0o660)
        s.listen(2)
        s.settimeout(1)
        while True:
            try:
                broker.tick()
            except Exception:
                # Retry restoration after interruption. No new trial can own
                # the unique slot while a previous close remains unresolved.
                time.sleep(1)
            try:
                conn,_ = s.accept()
            except TimeoutError:
                continue
            with conn:
                try:
                    serve_one(conn,broker,uid)
                except Exception:
                    pass  # a lost response cannot reissue an intent


if __name__ == "__main__":
    main()
