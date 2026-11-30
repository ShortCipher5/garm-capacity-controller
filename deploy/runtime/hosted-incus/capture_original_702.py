"""GitHub-hosted, isolated wire-contract experiment; never release capacity here."""
import datetime
import hashlib
import http.client
import json
import os
import pathlib
import re
import ssl
import subprocess
import sys
import time
import uuid


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def canonical_id(value):
    require(isinstance(value, str) and str(uuid.UUID(value)) == value, "invalid UUID")
    return value


def dispatch(data, project):
    require(data.get("type") == "async" and data.get("status_code") == 100, "not accepted")
    op = canonical_id(data["metadata"]["id"])
    prefix = "/1.0/operations/" + op
    require(data["operation"] in (prefix, prefix + "?project=" + project), "wrong operation URI")
    return op


def stamp(value):
    dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(dt.tzinfo is not None and dt.year > 1, "invalid server time")
    return dt


def terminal(op, expected_id, kind, resource):
    require(op["id"] == expected_id and op["class"] == "task", "operation identity mismatch")
    require(op["description"] == {"create": "Creating instance", "delete": "Deleting instance"}[kind],
            "operation kind mismatch")
    require((op["status_code"], op["status"], op["err"]) == (200, "Success", ""), "not terminal success")
    require(op["resources"] == {"instances": [resource]}, "operation lacks exact scoped instance binding")
    require(stamp(op["updated_at"]) >= stamp(op["created_at"]), "invalid operation chronology")
    return {k: op[k] for k in ("id", "class", "description", "status_code", "resources", "created_at", "updated_at")}


def main():
    env = os.environ
    require(env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and env.get("GCC_HOSTED_INCUS_AUTH_ENDPOINT") == "https://127.0.0.1:8443", "not hosted loopback")
    project, existing = env["GCC_HOSTED_INCUS_AUTH_PROJECT"], env["GCC_HOSTED_INCUS_AUTH_GUEST"]
    image, pool, test_binary = sys.argv[1:]
    require(pathlib.Path(test_binary).is_absolute() and pathlib.Path(test_binary).is_file(),
            "missing prebuilt disposable Go test")

    suffix = existing.removeprefix("garm-ci-")
    require(re.fullmatch("[a-z0-9]{8}", suffix) and existing == "garm-ci-" + suffix
            and project == "garm-ci-project-" + suffix and pool == "garm-ci-dir-" + suffix
            and re.fullmatch("[a-f0-9]{64}", image), "invalid fixture scope")
    work = pathlib.Path(env["GCC_HOSTED_INCUS_AUTH_DIR"])
    tls = ssl.create_default_context(cafile=str(work / "daemon.pem"))
    tls.load_cert_chain(work / "allowed.pem", work / "allowed.key")
    query = "?project=" + project
    name = existing + "-original"
    resource = "/1.0/instances/" + name + query

    def api(method, path, body=None, statuses=(200,)):
        con = http.client.HTTPSConnection("127.0.0.1", 8443, context=tls, timeout=10)
        try:
            con.request(method, path, None if body is None else json.dumps(body),
                        {"Content-Type": "application/json"})
            r = con.getresponse()
            require(r.status in statuses, f"{method} {path.split('?')[0]} returned {r.status}")
            data = r.read(2**20 + 1)
            require(len(data) <= 2**20, "oversized API reply")
            return json.loads(data)
        finally:
            con.close()

    def capture(method, path, body, kind):
        op = dispatch(api(method, path, body, (202,)), project)
        op_path = "/1.0/operations/" + op
        # Wait on the ID returned by dispatch, never discover an operation by name.
        end = time.monotonic() + 60
        while time.monotonic() < end:
            result = api("GET", op_path + query)
            require(result["type"] == "sync" and result["metadata"]["id"] == op, "invalid operation GET")
            state = result["metadata"]
            if state["status_code"] >= 200:
                return terminal(state, op, kind, resource)
            time.sleep(0.15)
        raise ValueError("terminal operation not observed within 60s")

    root = api("GET", "/1.0" + query)["metadata"]
    require(root["auth"] == "trusted" and root["environment"]["server_version"] == "7.0.2",
            "unexpected peer version or certificate authorization")
    require(api("GET", resource, statuses=(404,))["error_code"] == 404, "existing fixture")
    def run_reader(phase, op, subject):
        testenv = dict(os.environ, GCC_HOSTED_RECEIPT_PHASE=phase, GCC_HOSTED_RECEIPT_ID=op["id"],
                       GCC_HOSTED_RECEIPT_UUID=subject["volatile.uuid"],
                       GCC_HOSTED_RECEIPT_GENERATION=subject["volatile.uuid.generation"])
        r = subprocess.run([test_binary, "-test.run", "^TestHostedOriginalReceiptReader702$", "-test.v"],
                           env=testenv, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=7)
        print(r.stdout, end="", flush=True)
        require(r.returncode == 0 and "--- PASS: TestHostedOriginalReceiptReader702 (" in r.stdout,
                "Go original operation receipt capture did not pass")

    create = capture("POST", "/1.0/instances" + query, {
        "name": name, "type": "container", "profiles": [],
        "source": {"type": "image", "fingerprint": image}, "config": {"limits.cpu": "1",
        "limits.memory": "256MiB", "security.privileged": "false",
        "user.runner-controller-id": "fixture-original", "user.runner-pool-id": "fixture-pool",
        "user.garm-capacity.reservation": hashlib.sha256(name.encode("ascii")).hexdigest()},
        "devices": {"root": {"type": "disk", "path": "/", "pool": pool}}}, "create")
    try:
        instance = api("GET", resource)["metadata"]
        require(instance["name"] == name and instance["status_code"] == 102, "unexpected instance")
        config = instance["expanded_config"]
        subject = {k: canonical_id(config[k]) for k in ("volatile.uuid", "volatile.uuid.generation")}
        stamp(instance["created_at"])
        run_reader("create", create, subject)
    finally:
        delete = capture("DELETE", resource, None, "delete")
    run_reader("delete", delete, subject)
    require(create["id"] != delete["id"], "reused operation ID")
    require(api("GET", resource, statuses=(404,))["error_code"] == 404, "instance still exists")
    print(json.dumps({"version": "7.0.2", "create": create, "delete": delete,
                      "observed_instance": subject, "release_authorized": False}, sort_keys=True))


if __name__ == "__main__":
    main()
