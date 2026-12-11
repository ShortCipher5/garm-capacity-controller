#!/usr/bin/env python3
"""production_entry_gate.py — trusted reporting helpers for the production
allocation entry gate (#915/#907).

Every subcommand fails closed and prints machine-readable evidence. The
workflow (default branch only, dispatch-only, behind an approving GitHub
environment) calls these steps; nothing here treats API resolvability as
approval and nothing publishes success on missing, skipped or failed
evidence.
"""
import argparse
import os
import re
import subprocess
import sys

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
CONTEXT = "production-entry-child/vm"
CHILD = "TestAllocateStorageProductionEntryFreshAndResume/fresh_and_resume"


def die(msg: str) -> "None":
    print(f"REFUSED: {msg}", file=sys.stderr)
    sys.exit(1)


def cmd_validate(args) -> None:
    """Validate the candidate SHA as data and require recorded approval."""
    sha = args.sha.strip()
    if not SHA_RE.match(sha):
        die(f"sha must be the exact 40-char lowercase hex commit id, got {sha!r}")
    if os.path.basename(sha) != sha or "/" in sha or ".." in sha:
        die("sha must be plain data, never a ref or path")
    approvals_dir = os.path.join(args.evidence_dir, "approvals")
    approved = False
    if os.path.isdir(approvals_dir):
        for name in sorted(os.listdir(approvals_dir)):
            path = os.path.join(approvals_dir, name)
            try:
                with open(path, "r", encoding="ascii") as fh:
                    if fh.read().strip() == sha:
                        approved = True
                        break
            except OSError:
                continue
    if not approved:
        die("candidate SHA has no recorded independent approval; refusing to run its code on the disposable guest")
    resolved = subprocess.run(
        ["gh", "api", f"repos/{args.repository}/commits/{sha}", "--jq", ".sha"],
        capture_output=True, text=True, check=False)
    if resolved.returncode != 0 or resolved.stdout.strip() != sha:
        die("candidate does not resolve to an immutable commit of the approved repository")
    print(f"validated approved candidate sha: {sha}")


def cmd_verify_checkout(args) -> None:
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    print(f"checkout HEAD: {head}")
    print(f"approved sha:  {args.sha}")
    if head != args.sha:
        die("checked-out HEAD does not match the approved candidate SHA")
    print("checkout matches the approved candidate")


def cmd_verify_env(args) -> None:
    uname = subprocess.run(["uname", "-sr"], capture_output=True, text=True, check=True).stdout.strip()
    fs = subprocess.run(["stat", "-f", "-c", "%T", os.getcwd()], capture_output=True, text=True, check=True).stdout.strip()
    uid = str(os.geteuid())
    print(f"uname: {uname}")
    print(f"filesystem: {fs}")
    print(f"uid: {uid}")
    if " 6.12." not in uname:
        die(f"kernel is not 6.12.x: {uname}")
    if fs != "ext2/ext3":
        die(f"working tree is not ext4: {fs}")
    if uid != "0":
        die("not root")
    print("guest environment verified")


def cmd_verify_child(args) -> None:
    """The child must have passed exactly once; anything else fails closed."""
    try:
        with open(args.log, "r", encoding="utf-8", errors="replace") as fh:
            log = fh.read()
    except OSError:
        die(f"child log unavailable: {args.log}")
    passes = sum(1 for line in log.splitlines() if f"--- PASS: {CHILD}" in line)
    bad = sum(1 for line in log.splitlines()
              if f"--- SKIP: {CHILD}" in line or f"--- FAIL: {CHILD}" in line)
    print(f"child pass lines: {passes} skip/fail lines: {bad}")
    if passes != 1 or bad != 0:
        die("fresh_and_resume must pass exactly once with zero skips and zero failures")


def cmd_status_state(args) -> None:
    """Compute the publishable state purely from verified evidence files."""
    try:
        cmd_verify_child(argparse.Namespace(log=args.log))
        state = "success"
    except SystemExit:
        state = "failure"
    print(state)


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("validate")
    p.add_argument("--sha", required=True)
    p.add_argument("--repository", required=True)
    p.add_argument("--evidence-dir", required=True)
    p.set_defaults(fn=cmd_validate)
    p = sub.add_parser("verify-checkout")
    p.add_argument("--sha", required=True)
    p.set_defaults(fn=cmd_verify_checkout)
    p = sub.add_parser("verify-env")
    p.set_defaults(fn=cmd_verify_env)
    p = sub.add_parser("verify-child")
    p.add_argument("--log", required=True)
    p.set_defaults(fn=cmd_verify_child)
    p = sub.add_parser("status-state")
    p.add_argument("--log", required=True)
    p.set_defaults(fn=cmd_status_state)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
