#!/usr/bin/python3
"""Fixture ONLY. No path in this process creates real infrastructure."""
import base64
import json
import os
from pathlib import Path
import sys
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener

state = Path(os.environ["GARM_PROVIDER_CONFIG_FILE"]).parent
command = os.environ["GARM_COMMAND"]
identity = os.environ.get("GARM_INSTANCE_ID", "")
if command == "CreateInstance":
    identity = json.load(sys.stdin)["name"]


def record(event):
    with (state / "events").open("a") as log:
        print(json.dumps([time.monotonic(), event, identity, os.getpid()]), file=log)


def owns_receipt():
    receipt = state / "never-created"
    return receipt.exists() and receipt.read_text() == identity


def see_denial_for_this_runner():
    # Only the fixture's private temp directory contains this synthetic session.
    transport = build_opener(ProxyHandler({}))
    endpoint, token, stdout_marker, stderr_marker = json.loads((state / "marker-mode").read_text())
    request = Request(endpoint + "/api/v1/instances/" + quote(identity, safe=""),
                      headers={"Authorization": "Bearer " + token})
    try:
        with transport.open(request, timeout=1) as response:
            row = json.load(response)
    except HTTPError as error:
        record(f"observation-http-{error.code}")
        return
    fault = base64.b64decode(row.get("provider_fault", ""), validate=True)
    if row["status"] == "error":
        # Check full token equality against the two ABI stream fields, not loose substring matching.
        stdout = f"stdout: {stdout_marker}; stderr: ".encode()
        stderr = f"stderr: {stderr_marker}: exit status 1".encode()
        matches = stdout in fault and stderr in fault
        if stdout_marker.startswith("garm-capacity-no-dispatch-v1:"):
            # The installed parser accepts one exact stock error tail, not an
            # arbitrary occurrence of a marker in debug text.
            expected = (f"provider binary failed with stdout: {stdout_marker}; "
                        f"stderr: {stderr_marker}: exit status 1").encode()
            matches = fault.count(stdout_marker.encode()) == 1 and fault.endswith(expected)
        record("marker-visible-in-error" if matches else "marker-missing-in-error")
    else:
        record("marker-visible-before-error" if stdout_marker.encode() in fault or stderr_marker.encode() in fault
               else "marker-missing-before-error")


if command == "CreateInstance":
    record("create")
    if not (state / "reveal").exists():
        # By construction the first fake process performs no external create.
        (state / "never-created").write_text(identity)
        if (state / "marker-mode").exists():
            _, _, stdout_marker, stderr_marker = json.loads((state / "marker-mode").read_text())
            sys.stdout.write(stdout_marker)
            sys.stderr.write(stderr_marker)
            sys.exit(1)
        time.sleep(45)  # The unmodified stock parent must kill us first.
        record("timeout-missed")
        sys.exit(1)
    if not owns_receipt():
        sys.exit(1)
    record("created")
    print(json.dumps({"name": identity, "provider_id": identity, "status": "running"}))
elif command == "DeleteInstance":
    if (state / "marker-mode").exists():
        see_denial_for_this_runner()
    known_absent = (state / "reveal").exists() and owns_receipt()
    record("absence-proven" if known_absent else "indeterminate")
    sys.exit(30 if known_absent else 1)
elif command == "ListInstances":
    print("[]")
else:
    sys.exit(1)
