"""Runs inside the fresh guest only; uses the same stdin contract as the SSH entrypoint."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


def call(mode, state="", version="", success=True):
    nonce = os.urandom(32).hex()
    r = subprocess.run(["/usr/bin/python3", "-I", "/root/recipe.py"],
                       input=json.dumps([mode, state, version, nonce]), capture_output=True,
                       text=True, timeout=300, check=False)
    if not success:
        assert r.returncode != 0 and not r.stdout, "uncertain intent must not be replayed"
        return
    if r.returncode != 0:
        raise RuntimeError("guest setup did not produce a verified result: " + r.stderr[:200])
    data = json.loads(r.stdout)
    assert data["nonce"] == nonce and data["placement_eligible"] is False
    return data


def inventory(path):
    return json.loads(subprocess.check_output(["/usr/bin/incus", "query", "/1.0/" + path], timeout=20))


def main():
    assert os.geteuid() == 0
    a = call("inspect")
    assert a["state"] == "missing" and a["server_version"], a["state"]
    print("Reviewed signed native candidate:", a["server_version"], flush=True)
    b = call("apply", "missing", a["server_version"])
    assert (b["outcome"], b["state"]) == ("verified", "configured")
    assert re.fullmatch("[0-9a-f]{64}", b["server_certificate_sha256"])
    pools = inventory("storage-pools?recursion=1")
    assert len(pools) == 1 and pools[0]["driver"] == "dir", "minimal storage is not a directory pool"
    before = [pools, inventory("profiles/default"), inventory("networks?recursion=1")]
    c = call("apply", "configured", b["server_version"])
    assert c["outcome"] == "preserved" and c["server_certificate_sha256"] == b["server_certificate_sha256"]
    assert call("apply", "missing", a["server_version"])["outcome"] == "changed"
    assert before == [inventory("storage-pools?recursion=1"), inventory("profiles/default"), inventory("networks?recursion=1")]
    journal = Path("/var/lib/garm-capacity-incus-onboarding/operation")
    assert [r.split()[0] for r in journal.read_text().splitlines()] == ["unknown", "verified"]
    with journal.open("a") as out:
        out.write("unknown " + hashlib.sha256(b"interrupted fixture").hexdigest() + "\n")
    call("apply", "configured", b["server_version"], success=False)
    assert call("inspect")["state"] == "configured"
    print("PASS fresh Debian install, identity, preservation and interruption safety; no placement grant")


if __name__ == "__main__":
    main()
