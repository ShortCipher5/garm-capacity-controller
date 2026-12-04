#!/usr/bin/env python3
"""Prepare one leaf for the exact typed-close fixture, without sudo.

Use only in a disposable hosted Linux VM. From an already-running, same-UID
systemd user service named gcc-typed-counter-<16 hex>.service, with Delegate=
cpu memory, DelegateSubgroup=runner, and NoNewPrivileges=yes, have the service
owner enable cpu and memory in that unit's empty delegated cgroup root
before invoking this helper. The helper never enables controllers, creates a
systemd unit, or moves an existing process. Pre-stage the reviewed Go binary,
module/cache inputs and exact working tree; this helper uses no module network.
The launcher must supply a reviewed PATH/toolchain and preverified module and
build caches in this disposable VM. The RUNNER_ENVIRONMENT marker is a guard
against accidental use, not evidence of host identity or authorization.

With no flag it only checks preconditions. Pass --run explicitly to create a
private leaf and execute the named Go race test once, as the current user.
"""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time

CGROOT = Path("/sys/fs/cgroup")
PACKAGE = "github.com/ShortCipher5/garm-capacity-controller/integration/offlinestack"
PARENT = "TestOfflineManagedDemandThroughNativeCreationAndRestart"
FULL_TEST = PARENT + "/journal-ack-lost/typed-original-counter-close"
SELECTOR = "^" + PARENT + "$/^journal-ack-lost$/^typed-original-counter-close$"
LIMIT = 8 * 1024 * 1024


def require(value, message):
    if not value:
        raise ValueError(message)


def scoped_unit(cgroup, uid):
    prefix = f"/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/"
    require(cgroup.startswith(prefix), "not inside the expected systemd user slice")
    rest = cgroup[len(prefix):]
    match = re.fullmatch(r"(gcc-typed-counter-[a-f0-9]{16}\.service)/runner", rest)
    require(match is not None, "not inside the dedicated delegate subgroup")
    return cgroup.removesuffix("/runner"), match[1]


def exact_pass(raw):
    require(len(raw) <= LIMIT, "test output too large")
    target, package = [], []
    for line in raw.splitlines():
        event = json.loads(line)
        require(isinstance(event, dict), "unexpected test record")
        if event.get("Package") != PACKAGE:
            continue
        action = event.get("Action")
        if event.get("Test") == FULL_TEST and action in ("run", "pass", "fail", "skip"):
            target.append(action)
        elif "Test" not in event and action in ("pass", "fail", "skip"):
            package.append(action)
    require(target == ["run", "pass"] and package == ["pass"], "required test did not pass exactly once")


def local_environment():
    # Do not pass GitHub, GARM, SSH, or registry environment credentials.
    keys = ("PATH", "HOME", "TMPDIR", "GOMODCACHE", "GOCACHE")
    return {
        **{key: os.environ[key] for key in keys if key in os.environ},
        "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local",
        "GOPROXY": "off", "GOSUMDB": "off", "GOTELEMETRY": "off", "CGO_ENABLED": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
    }


def check_repo(sha, env):
    require(re.fullmatch(r"[a-f0-9]{40}", sha) is not None, "expected a full reviewed commit SHA")
    git = ["/usr/bin/git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]

    def query(*args):
        return subprocess.check_output([*git, *args], env=env,
                                       stderr=subprocess.DEVNULL, timeout=10).decode().strip()

    require(Path(query("rev-parse", "--show-toplevel")) == Path.cwd(), "run from exact repository root")
    require(query("rev-parse", "HEAD") == sha, "unexpected source commit")
    tracked = query("ls-files", "-v", "-z").split("\0")
    require(tracked[-1] == "" and len(tracked) > 1 and all(line.startswith("H ") for line in tracked[:-1]),
            "source index conceals a tracked file")
    require(query("status", "--porcelain", "--untracked-files=all", "--ignored") == "",
            "source tree is not clean")


def preflight():
    uid = os.getuid()
    require(uid > 0 and os.getresuid() == (uid,) * 3, "requires one non-root uid")
    gid = os.getgid()
    require(os.getresgid() == (gid,) * 3, "unexpected saved or effective group")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    require(status["NoNewPrivs"].strip() == "1" and all(
        int(status[key].strip(), 16) == 0 for key in ("CapPrm", "CapEff", "CapAmb")
    ), "requires NoNewPrivileges and no permitted, effective or ambient capabilities")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "requires explicit GitHub-hosted disposable runner context")
    mounts = [line.split(" - ", 1) for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    require(any(len(parts) == 2 and parts[0].split()[3:5] == ["/", os.fspath(CGROOT)]
                and parts[1].split()[0] == "cgroup2" for parts in mounts),
            "requires canonical host-visible cgroup2 mount")
    cgroups = Path("/proc/self/cgroup").read_text().splitlines()
    require(len(cgroups) == 1 and cgroups[0].startswith("0::/"), "requires a unified cgroup v2 hierarchy")
    cgroup = cgroups[0][3:]
    unit_cgroup, unit = scoped_unit(cgroup, uid)
    unit_path = CGROOT / unit_cgroup.lstrip("/")
    require(unit_path.resolve(strict=True) == unit_path, "unit cgroup path is not canonical")
    # Trust cgroup membership from procfs, not a user-supplied writable path.
    # Unit metadata corroborates delegation but cannot substitute for kernel preflight.
    meta = subprocess.check_output([
        "/usr/bin/systemctl", "--user", "show", unit,
        "--property=ControlGroup,Delegate,DelegateSubgroup",
    ], stderr=subprocess.DEVNULL, timeout=5, text=True)
    observed = dict(line.split("=", 1) for line in meta.splitlines() if "=" in line)
    require(observed == {"ControlGroup": unit_cgroup, "Delegate": "yes", "DelegateSubgroup": "runner"},
            "user unit delegation configuration does not match kernel membership")
    fd = os.open(unit_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        require((unit_path / "cgroup.type").read_text().strip() == "domain"
                and not (unit_path / "cgroup.procs").read_text().strip(),
                "delegated unit root is not an empty cgroup domain")
        require({"cpu", "memory"} <= set((unit_path / "cgroup.subtree_control").read_text().split()),
                "cpu and memory must already be enabled on the delegated unit")
        require(os.fstat(fd).st_uid == uid and (unit_path / "cgroup.procs").stat().st_uid == uid
                and os.access(unit_path / "cgroup.procs", os.W_OK),
                "unit root and common-ancestor membership are not delegated to this uid")
        require(str(os.getpid()) in (unit_path / "runner/cgroup.procs").read_text().split(),
                "helper is not in the authenticated runner child")
    except BaseException:
        os.close(fd)
        raise
    return unit_path, fd


def collect_private_process(command, env, timeout):
    # A child with an unreaped leader still reserves its PID/process group ID.
    # Don't use Popen.poll/wait until after the final group signal: the leader
    # can have exited while another member keeps the output pipe open.
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            "requires default child-exit handling")
    deadline = time.monotonic() + timeout
    raw = bytearray()
    process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0 and selector.select(remaining), "Go test exceeded its deadline")
                chunk = os.read(process.stdout.fileno(), min(65536, LIMIT + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
                require(len(raw) <= LIMIT, "test output too large")
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "Go test exceeded its deadline")
            status = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if status is not None:
                require(status.si_code == os.CLD_EXITED and status.si_status == 0, "Go test returned a nonzero exit")
                return raw
            time.sleep(min(remaining, 0.05))
    finally:
        try:
            # No code above consumed the child. If the leader is gone, the
            # unreaped zombie is still the group-ID anchor; never signal a
            # possibly recycled ID after Popen has reaped it.
            try:
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError as exc:
                raise ValueError("private group leader is no longer anchored; refusing to signal") from exc
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        finally:
            process.stdout.close()
            process.wait(timeout=5)


def run_exact(path, env, go):
    command = [go, "test", "-mod=readonly", "-json", "-race", "-count=1",
               "-timeout=120s", "-run", SELECTOR, "./integration/offlinestack"]
    exact_pass(collect_private_process(command, {**env, "GCC_TYPED_COUNTER_FIXTURE_CGROUP": os.fspath(path)}, 135))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--run", action="store_true", help="explicitly create one leaf and run the exact test")
    args = parser.parse_args()
    env = local_environment()
    check_repo(args.expected_commit, env)
    go = shutil.which("go", path=env.get("PATH"))
    require(go is not None and os.path.isabs(go), "reviewed Go tool unavailable")
    unit_path, unit_fd = preflight()
    try:
        if not args.run:
            print("Preflight only. No fixture leaf created; no test run.")
            return
        name = "fixture-" + secrets.token_hex(16)
        os.mkdir(name, 0o700, dir_fd=unit_fd)
        leaf_stat = os.stat(name, dir_fd=unit_fd, follow_symlinks=False)
        try:
            leaf = unit_path / name
            require(stat.S_ISDIR(leaf_stat.st_mode) and leaf_stat.st_uid == os.getuid()
                    and leaf.resolve(strict=True) == leaf,
                    "new fixture leaf was not empty and owned by this uid")
            require(not (leaf / "cgroup.procs").read_text().strip() and os.access(leaf / "cgroup.procs", os.W_OK)
                    and (leaf / "cpu.stat").is_file() and (leaf / "memory.current").is_file(),
                    "fixture leaf lacks empty delegated membership or required counters")
            run_exact(leaf, env, go)
        finally:
            current = os.stat(name, dir_fd=unit_fd, follow_symlinks=False)
            require((current.st_dev, current.st_ino) == (leaf_stat.st_dev, leaf_stat.st_ino),
                    "fixture leaf changed; refusing to remove it")
            # rmdir never moves members or kills anything in this cgroup.
            os.rmdir(name, dir_fd=unit_fd)
        print(f"PASS {FULL_TEST} once; disposable fixture only.")
    finally:
        os.close(unit_fd)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"Typed-close fixture refused: {exc.__class__.__name__}: {exc}")
