#!/usr/bin/env python3
"""Check a pinned STOCK GARM binary's actual external-provider retry semantics."""
import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, ProxyHandler, build_opener

EXPECTED = "88999c32ae07b2be450cdd467c8925721951da1c1d51813f932c663c6e4a37d9"
PROVIDER = Path(__file__).resolve().with_name("provider.py")
LOCAL_HTTP = build_opener(ProxyHandler({}))


class Forge(BaseHTTPRequestHandler):
    """Minimal fake GHES: no workflow job, real runner registration or remote API."""
    def do_GET(self):
        path = self.path.split("?")[0]
        if path.endswith("/rate_limit"):
            core = {"limit": 5000, "remaining": 4999, "reset": int(time.time()) + 3600}
            payload = {"resources": {"core": core}, "rate": core}
        elif path.endswith("/runners/downloads"):
            payload = [{"os": "linux", "architecture": "x64",
                        "download_url": self.server.origin + "/unused",
                        "filename": "actions-runner-linux-x64-2.338.2.tar.gz"}]
        elif path.endswith("/actions/runners"):
            payload = {"total_count": 0, "runners": []}
        else:
            self.send_error(404)
            return
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def read_events(state):
    return [json.loads(line) for line in (state / "events").read_text().splitlines()]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def test(binary, wd, forge, marker_mode=False, plugin_marker=False):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    address = f"http://127.0.0.1:{port}"
    config = wd / "config.toml"
    (wd / "events").touch()
    (wd / "provider.conf").touch()
    config.write_text(f'''[default]
enable_webhook_management = false
[logging]
log_level = "info"
log_format = "text"
[jwt_auth]
secret = "{secrets.token_urlsafe(48)}"
time_to_live = "24h"
[apiserver]
bind = "127.0.0.1"
port = {port}
[database]
backend = "sqlite3"
passphrase = "{secrets.token_hex(16)}"
[database.sqlite3]
db_file = {json.dumps(str(wd / "garm.db"))}
busy_timeout_seconds = 5
[[provider]]
name = "probe"
provider_type = "external"
disable_jit_config = true
[provider.external]
provider_executable = {json.dumps(str(PROVIDER))}
config_file = {json.dumps(str(wd / "provider.conf"))}
interface_version = "v0.1.1"
exec_timeout_seconds = 2
''')
    # Don't inherit credentials or ambient proxies; non-loopback HTTP(S) goes
    # to an unused loopback port, including GARM's default background refreshes.
    env = {"HOME": str(wd), "PATH": "/bin:/usr/bin", "NO_PROXY": "127.0.0.1,localhost",
           "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9"}
    token = ""

    def api(method, path, data=None):
        body = json.dumps(data).encode() if data is not None else None
        req = Request(address + "/api/v1/" + path, data=body, method=method,
                      headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
        try:
            with LOCAL_HTTP.open(req, timeout=5) as res:
                return json.loads(res.read() or b"null")
        except HTTPError as err:
            raise RuntimeError(f"{method} {path}: HTTP {err.code}") from err

    logs = wd / "stock.log"
    with logs.open("w") as log:
        server = subprocess.Popen([binary, "--config", config], stdout=log,
                                  stderr=subprocess.STDOUT, cwd=wd, env=env)
        try:
            for _ in range(100):
                require(server.poll() is None, "stock daemon failed at startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("local GARM API did not listen")
            password = secrets.token_urlsafe(32)
            api("POST", "first-run", dict(email="probe@example.invalid", username="probe",
                                          full_name="Loopback Test", password=password))
            token = api("POST", "auth/login", dict(username="probe", password=password))["token"]
            markers = [("DENIAL-PROBE-" + secrets.token_hex(16)) for _ in range(2)]
            if plugin_marker:
                # Mirror capacity-provider's actual non-secret stdout and static
                # stderr bytes; no gateway credentials or real guests here.
                markers = ["garm-capacity-no-dispatch-v1:" + secrets.token_hex(32),
                           "capacity provider request unavailable\n"]
                marker_mode = True
            if marker_mode:
                # The temporary directory is mode 0700; nothing is printed or persisted.
                (wd / "marker-mode").write_text(json.dumps([address, token, *markers]))
            api("PUT", "controller", dict(metadata_url=address + "/api/v1/metadata",
                callback_url=address + "/api/v1/callbacks", webhook_url=address + "/webhooks",
                agent_url=address + "/agent", enable_agent_tools_sync=False))
            api("POST", "github/endpoints", dict(name="loop", base_url=forge,
                api_base_url=forge + "/", upload_base_url=forge + "/"))
            api("POST", "github/credentials", dict(name="fake", endpoint="loop", auth_type="pat",
                pat={"oauth2_token": "local-test-only"}))
            repo = api("POST", "repositories", dict(owner="local", name="fixture",
                credentials_name="fake", forge_type="github", webhook_secret="local-only",
                pool_balancer_type="roundrobin"))["id"]
            pool = api("POST", f"repositories/{repo}/pools", dict(provider_name="probe",
                max_runners=1, min_idle_runners=1, image="local", flavor="local", os_type="linux",
                os_arch="amd64", tags=["probe"], enabled=True, runner_bootstrap_timeout=5))["id"]
            states = []
            faults_by_status = {}
            deadline = time.monotonic() + 100
            while time.monotonic() < deadline:
                rows = api("GET", f"pools/{pool}/instances") or []
                require(len(rows) <= 1, "unexpected additional runner")
                status = rows[0]["status"] if rows else None
                if status and (not states or states[-1] != status):
                    states.append(status)
                if status:
                    fault = base64.b64decode(rows[0].get("provider_fault", ""), validate=True)
                    faults_by_status[status] = sum(marker.encode() in fault for marker in markers)
                events = read_events(wd)
                kinds = [e[1] for e in events]
                require("timeout-missed" not in kinds, "provider survived exec timeout")
                if kinds.count("indeterminate") >= 3 and not (wd / "reveal").exists():
                    require(status == "error", f"ambiguous cleanup did not hold error: {states}")
                    require(kinds.count("create") == 1, "create retried before safe cleanup")
                    (wd / "reveal").touch()
                if status == "running":
                    break
                time.sleep(.2)
            else:
                raise RuntimeError(f"timed out: states={states}, events={kinds}")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
    events = read_events(wd)
    kinds = [e[1] for e in events]
    observations = [kind for kind in kinds if kind.startswith(("marker-", "observation-"))]
    if marker_mode:
        require(observations == ["marker-missing-before-error"] + ["marker-visible-in-error"] * (kinds.count("indeterminate")),
                f"unexpected authenticated Delete observations: {observations}")
        require(faults_by_status.get("error") == 2, "lost marker while instance in error")
        require(all(count == 0 for status, count in faults_by_status.items() if status != "error"),
                "marker persisted outside the error state")
    else:
        require("timed out (context deadline exceeded)" in logs.read_text(), "no stock timeout report")
    kinds = [kind for kind in kinds if kind not in observations]
    require(len(set(e[2] for e in events)) == 1, "runner identity changed")
    require(kinds[0] == "create" and kinds.count("create") == 2 and
            kinds.count("indeterminate") >= 3 and
            all(kind == "indeterminate" for kind in kinds[1:-3]) and
            kinds[-3:] == ["absence-proven", "create", "created"], f"unexpected events: {kinds}")
    require("error" in states and states[-1] == "running", f"unexpected states: {states}")
    print(json.dumps({"binary_sha256": EXPECTED, "scope": "stock-only; synthetic forge/provider",
                      "states": states, "events": kinds,
                      **({"marker_observations_at_delete": observations,
                          "marker_count_in_provider_fault_by_status": faults_by_status} if marker_mode else {}),
                      "seconds_to_first_cleanup": round(events[1][0] - events[0][0], 2),
                      "seconds_to_recreate": round(events[-1][0] - events[0][0], 2)}, indent=2))


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("binary", type=Path, help="official GARM v0.2.2 linux-amd64 executable")
    markers = args.add_mutually_exclusive_group()
    markers.add_argument("--denial-marker", action="store_true", help="check provider_fault marker transport")
    markers.add_argument("--plugin-denial-marker", action="store_true",
                         help="verify the exact native plugin stdout/stderr error format")
    options = args.parse_args()
    binary = options.binary.resolve()
    with binary.open("rb") as reader:
        require(hashlib.file_digest(reader, "sha256").hexdigest() == EXPECTED,
                "unrecognized executable; expected official v0.2.2 linux-amd64")
    with tempfile.TemporaryDirectory(prefix="stock-provider-retry-") as tmp:
        with ThreadingHTTPServer(("127.0.0.1", 0), Forge) as forge:
            forge.origin = f"http://127.0.0.1:{forge.server_port}"
            threading.Thread(target=forge.serve_forever, daemon=True).start()
            try:
                test(binary, Path(tmp), forge.origin, options.denial_marker, options.plugin_denial_marker)
            finally:
                forge.shutdown()


if __name__ == "__main__":
    main()
