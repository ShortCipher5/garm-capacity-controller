#!/usr/bin/env bash
# Repeatable guarded-dir host setup & onboarding verification script.
#
# - Preserves existing Incus pools and boot/static loop mounts.
# - Scopes confinement to a dedicated slice (coexistence_scoped) by default;
#   never installs a host-wide loop/DM block.
# - Leaves failed, interrupted, or coexistence-conflicted hosts strictly
#   ineligible for shared scaling with zero silent fallback to an unverified dir pool.
set -euo pipefail

ONBOARD_BIN="${ONBOARD_BIN:-capacity-dir-onboard}"
CUSTODIAN_BIN="${CUSTODIAN_BIN:-capacity-dir-custodian}"
EXCLUSION_BIN="${EXCLUSION_BIN:-capacity-dir-exclusion-authority}"
FENCE_BIN="${FENCE_BIN:-capacity-dir-fence}"

ONBOARD_CFG=""
CUSTODIAN_CFG=""
EXCLUSION_CFG=""
FENCE_CFG=""
OUT_DIR=""
APPLY="false"

usage() {
  cat <<'EOF'
Usage: setup-dir-host.sh --onboard-config PATH --output-dir PATH [--custodian-config PATH] [--exclusion-config PATH] [--fence-config PATH] [--apply]

Default mode is strictly read-only dry-run (no host changes).
Pass --apply as root to perform repeatable directory setup and record durable setup-state.json.
Any failed check or coexistence conflict leaves the host ineligible for shared scaling.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --onboard-config) ONBOARD_CFG="$2"; shift 2 ;;
    --custodian-config) CUSTODIAN_CFG="$2"; shift 2 ;;
    --exclusion-config) EXCLUSION_CFG="$2"; shift 2 ;;
    --fence-config) FENCE_CFG="$2"; shift 2 ;;
    --output-dir) OUT_DIR="$2"; shift 2 ;;
    --apply) APPLY="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$ONBOARD_CFG" || -z "$OUT_DIR" ]]; then
  usage >&2
  exit 2
fi

umask 077

if [[ "$APPLY" != "true" ]]; then
  echo "[dry-run] would mkdir -p $OUT_DIR"
  if [[ -n "$CUSTODIAN_CFG" ]]; then
    echo "[dry-run] would run: $CUSTODIAN_BIN preflight $CUSTODIAN_CFG > $OUT_DIR/custodian-preflight.json"
  fi
  if [[ -n "$EXCLUSION_CFG" ]]; then
    echo "[dry-run] would run: $EXCLUSION_BIN preflight $EXCLUSION_CFG > $OUT_DIR/exclusion-preflight.json"
  fi
  if [[ -n "$FENCE_CFG" ]]; then
    echo "[dry-run] would run: $FENCE_BIN preflight $FENCE_CFG > $OUT_DIR/fence-preflight.json"
  fi
  echo "[dry-run] would run: $ONBOARD_BIN setup $ONBOARD_CFG"
  echo "[dry-run] existing Incus pools and boot mounts are never modified; failed setup stays ineligible."
  exit 0
fi

mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"

if [[ -n "$CUSTODIAN_CFG" ]]; then
  "$CUSTODIAN_BIN" preflight "$CUSTODIAN_CFG" > "$OUT_DIR/custodian-preflight.json" || true
fi
if [[ -n "$EXCLUSION_CFG" ]]; then
  "$EXCLUSION_BIN" preflight "$EXCLUSION_CFG" > "$OUT_DIR/exclusion-preflight.json" || true
fi
if [[ -n "$FENCE_CFG" ]]; then
  "$FENCE_BIN" preflight "$FENCE_CFG" > "$OUT_DIR/fence-preflight.json" || true
fi

"$ONBOARD_BIN" setup --apply "$ONBOARD_CFG" | tee "$OUT_DIR/setup-result.json"
"$ONBOARD_BIN" check "$ONBOARD_CFG" | tee "$OUT_DIR/onboarding-report.json"
