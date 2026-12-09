#!/usr/bin/env bash
# Operator rollback for guarded Incus dir scaling.
#
# Stops new placements FIRST without erasing charges, tombstones, or journals,
# preserves active owners/custodians so in-flight originals can reconcile, and
# NEVER copies a live SQLite WAL .db file directly.
set -euo pipefail

WRITER_BIN="${WRITER_BIN:-capacity-tier1-writer}"
LEDGER_BIN="${LEDGER_BIN:-capacity-ledger}"
OPERATOR_CFG=""
OUTPUT_DIR=""
OFFLINE_V32_LEDGER=""
DRY_RUN="false"

usage() {
  cat <<'EOF'
Usage: rollback-dir-scaling.sh --operator-config PATH --output-dir PATH [--offline-v32-ledger PATH] [--dry-run]

Actions:
  1. Pause new grant issuance via `capacity-tier1-writer pause` (stops new placements immediately).
  2. Capture canonical writer status, active charges, and held originals via `capacity-tier1-writer status`.
  3. Optionally export a consistent offline v32 ledger backup via `capacity-ledger backup`
     (never copies a raw live WAL .db file in isolation).
  4. Never erases charges, deletes journals, kills running guests, or modifies production stock pools.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --operator-config) OPERATOR_CFG="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --offline-v32-ledger) OFFLINE_V32_LEDGER="$2"; shift 2 ;;
    --dry-run) DRY_RUN="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$OPERATOR_CFG" || -z "$OUTPUT_DIR" ]]; then
  usage >&2
  exit 2
fi

umask 077
TS="$(date -u +%Y%m%dT%H%M%SZ)"

if [[ "$DRY_RUN" == "true" ]]; then
  echo "[dry-run] would mkdir -p $OUTPUT_DIR"
  echo "[dry-run] would run: $WRITER_BIN pause --config $OPERATOR_CFG"
  echo "[dry-run] would run: $WRITER_BIN status --config $OPERATOR_CFG > $OUTPUT_DIR/writer-status-$TS.json"
  if [[ -n "$OFFLINE_V32_LEDGER" ]]; then
    echo "[dry-run] would run: $LEDGER_BIN backup --source $OFFLINE_V32_LEDGER --destination $OUTPUT_DIR/offline-ledger-$TS.db"
  fi
  echo "[dry-run] charges, journals, active owners, custodians, and running guests are preserved."
  exit 0
fi

mkdir -p "$OUTPUT_DIR"
chmod 0700 "$OUTPUT_DIR"

echo "1/3 Pausing new grants on active Tier 1 writer (preserving all charges and journals)..."
"$WRITER_BIN" pause --config "$OPERATOR_CFG" | tee "$OUTPUT_DIR/pause-$TS.json"

echo "2/3 Capturing canonical status, active charges, and held originals..."
"$WRITER_BIN" status --config "$OPERATOR_CFG" > "$OUTPUT_DIR/writer-status-$TS.json"

if [[ -n "$OFFLINE_V32_LEDGER" ]]; then
  echo "3/3 Exporting consistent offline ledger snapshot via capacity-ledger backup..."
  "$LEDGER_BIN" backup --source "$OFFLINE_V32_LEDGER" --destination "$OUTPUT_DIR/offline-ledger-$TS.db"
else
  echo "3/3 No offline v32 ledger path supplied; active v33 ledger and independent anchor/custody journals remain preserved in place."
fi

echo "Rollback fence complete. Leave active owners, custodians, and running guests intact until all held originals reconcile."
echo "Only disable dir service units after placement is fenced and held originals are accounted for."
