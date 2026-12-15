"""Disposable broker, local IPC, real Ed25519 and SQLite. No GitHub requests."""
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import installed_pair as q
import pair_control as b
import pair_issuer as issuer
import test_installed_pair as fixtures


class BrokerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.f = fixtures.Pair()
        self.f.setUp()
        self.p = self.f.p
        for role in ("witness","control"):
            folder = self.dir/role
            folder.mkdir()
            key = folder/"control.pem"
            subprocess.check_call(["openssl","genpkey","-algorithm","ED25519","-out",key])
            self.p[role+"_key"] = subprocess.check_output(
                ["openssl","pkey","-in",key,"-pubout","-outform","DER"])[-32:].hex()
        self.scope = q.sha(q.encode(self.p))
        self.case = fixtures.CASE
        self.revoked = []
        self.issued = []
        self.bad = None
        def install(module, name, value):
            ctx = patch.object(module,name,value)
            ctx.start()
            self.addCleanup(ctx.stop)
        install(b,"PRIVATE",self.dir/"control")
        install(b,"observe",self.observe)
        install(b,"physical",lambda d,p:[q.secrets.token_hex(32),q.secrets.token_hex(32)])
        install(issuer,"issue",self.mint)
        install(issuer,"revoke",self.revoked.append)
        self.open()

    def open(self):
        self.service = b.Broker(self.dir/"state.db", self.p, self.scope)
        self.addCleanup(self.service.db.close)

    def mint(self, p, slot, permission, remember):
        self.issued.append((slot,permission))
        token = "disposable-"+str(len(self.issued))
        remember(token)
        return token,b.utc(3200)

    def observe(self, req):
        op = req["op"]
        d,_ = self.f.control(op)
        d.pop("grants",None)
        d.update(request=req,at=b.utc(),status="ok",lease_until=b.utc(3000),
                 prior_holds_sha256="1"*64,restored_holds_sha256="1"*64)
        for h in d["hosts"].values():
            h["at"]=b.utc()
        if self.bad:
            self.bad(op,d)
        with patch.object(b,"PRIVATE",self.dir/"witness"):
            return dict(data=d,signature=b.sign(d))

    def request(self, op):
        return dict(case=self.case, profile=self.scope, op=op, nonce=q.secrets.token_hex(32))

    def call(self, op):
        return self.service.handle(self.request(op))

    @unittest.skipUnless(os.getuid()==0, "coordinator requires root peer")
    def test_coordinator_checks_both_signatures_over_unix_socket(self):
        # In production main() requires a separately enrolled non-root client.
        with socket.socket(socket.AF_UNIX) as listener, patch.object(q,"ROOT",self.dir):
            listener.bind(str(self.dir/"control.sock"))
            listener.listen(1)
            listener.settimeout(5)
            client=q.Control(self.p,self.case,self.scope)
            def connect():
                conn,_=listener.accept()
                with conn:
                    b.serve_one(conn,self.service,os.getuid())
            response=[]
            def read():
                response.append(client("inspect"))
            worker=threading.Thread(target=read)
            worker.start()
            connect()
            worker.join(6)
            data,tokens=response[0]
            q.ready(self.p,data,q.EMPTY,2100)
            q.grant(data,tokens,"ab","observe",set())

    def test_socket_journal_and_replay(self):
        for op in ("inspect","arm_a","arm_b","contention","terminal","close"):
            req = self.request(op)
            client,server = socket.socketpair()
            with client,server:
                client.sendall(q.encode(req)+b"\n")
                b.serve_one(server,self.service,os.getuid())
                with client.makefile("rb") as stream:
                    reply = q.decode(stream.readline(q.BOUND))
                self.assertEqual(reply["data"]["status"],"ok")
                q.verify_signature(self.p["control_key"],q.encode(reply["data"]),reply["signature"])
                q.verify_signature(self.p["witness_key"],q.encode(reply["observation"]["data"]),
                                   reply["observation"]["signature"])
            if op.startswith("arm"):
                with self.assertRaises(q.Stop):
                    self.service.handle(req)
        self.assertIsNone(self.service.active())
        self.assertEqual(len(self.revoked),4)
        self.assertEqual(len(self.issued),4)
        self.assertTrue(all(b"disposable-" not in v for v, in self.service.db.execute("SELECT signed FROM receipts")))
        self.assertRaises(b.sqlite3.IntegrityError,self.call,"inspect")
        self.call("close")

    def test_failed_physical_read_no_grant(self):
        self.bad = lambda op,d: d["hosts"]["b"].update(reconciled=False)
        with self.assertRaisesRegex(q.Stop,"inventory"):
            self.call("inspect")
        self.assertFalse(self.issued)
        self.assertEqual(self.service.active()[2],"closing")

    def test_restart_and_uncertain_cleanup(self):
        self.call("inspect")
        self.call("arm_a")
        self.case = "d"*32
        for op in ("inspect","close","arm_b"):
            self.assertRaises(q.Stop,self.call,op)
        self.assertFalse(self.revoked)
        self.service.db.close()
        self.open()
        self.bad = lambda op,d: d.update(counts=q.ONE, ownership="unknown")
        self.service.tick()
        self.assertEqual(len(self.revoked),3)
        self.assertEqual(self.service.active()[2],"closing")
        self.bad = None
        self.service.retry_close = 0
        self.service.tick()
        self.assertIsNone(self.service.active())

    def test_ambiguous_mint_holds_through_expiry(self):
        with patch.object(issuer,"issue",side_effect=TimeoutError):
            self.assertRaises(TimeoutError,self.call,"inspect")
        self.assertRaisesRegex(q.Stop,"revocation",self.call,"close")
        self.assertEqual(self.service.active()[2],"closing")

    def test_expired_write_lifetime_revoked_while_trial_active(self):
        self.call("inspect")
        self.call("arm_a")
        self.service.db.execute("UPDATE grants SET revoke_at=0 WHERE token='disposable-3'")
        self.service.tick()
        self.assertEqual(self.revoked,["disposable-3"])
        self.assertEqual(self.service.active()[2],"arm_a")

    def test_restored_hold_must_match_inspection(self):
        self.call("inspect")
        self.bad = lambda op,d: d.update(restored_holds_sha256="2"*64)
        self.assertRaisesRegex(q.Stop,"hold_mismatch",self.call,"close")
        self.assertEqual(self.service.active()[2],"closing")
        self.assertEqual(len(self.revoked),2)

    def test_replayed_physical_challenge(self):
        with patch.object(b,"physical",return_value=["a"*64,"b"*64]):
            self.call("inspect")
            self.assertRaisesRegex(q.Stop,"inventory",self.call,"arm_a")
            self.assertEqual(len(self.issued),2)
            self.assertEqual(len(self.revoked),2)

    def test_receipt_cannot_cross_nonce(self):
        signed = self.observe(self.request("inspect"))
        with patch.object(b,"observe",return_value=signed):
            self.assertRaisesRegex(q.Stop,"observation",self.call,"inspect")
        self.assertFalse(self.issued)


class Scope(unittest.TestCase):
    def test_exact_grants_and_reject_broad_response(self):
        f = fixtures.Pair()
        f.setUp()
        for permission, permissions in (("observe",dict(actions="read",contents="read")),
                                        ("dispatch",dict(actions="write"))):
            install = dict(app_id=33, id=99, suspended_at=None,repository_selection="selected")
            grant = dict(token="example",permissions=permissions,expires_at=b.utc(3200),repositories=[dict(id=10)])
            for extra in (False,True):
                seen=[]
                if extra:
                    grant["permissions"]=dict(permissions,administration="write")
                with patch.object(issuer,"jwt",return_value="test"), patch.object(
                        issuer,"exchange",side_effect=[install,grant]) as exchange:
                    if extra:
                        self.assertRaises(q.Stop,issuer.issue,f.p,"a",permission,seen.append)
                    else:
                        issuer.issue(f.p,"a",permission,seen.append)
                    self.assertEqual(exchange.call_args.args[3],dict(repository_ids=[10],permissions=permissions))
                    self.assertEqual(seen,["example"])
