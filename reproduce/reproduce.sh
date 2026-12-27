#!/usr/bin/env bash
# Correctover minimal reproduction — stdlib + python3 only, no registration, no network beyond two git clones.
# Verifies: (1) verifier-divergence-corpus byte integrity vs pinned manifest.sha256
#           (2) ccs-conformance-vectors full checker run (cases, receipts, verdicts)
# Output:   verification-report.json (per-artifact PASS/FAIL) — exit 0 only if everything PASSes.
set -euo pipefail
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
REPORT="$(pwd)/verification-report.json"
echo "[1/3] clean clones (depth 1)"
git clone --depth 1 https://github.com/DSHCorrectover/verifier-divergence-corpus.git "$WORK/vdc" >/dev/null 2>&1
git clone --depth 1 https://github.com/DSHCorrectover/ccs-conformance-vectors.git   "$WORK/ccv" >/dev/null 2>&1
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VDC_SHA="$(git -C "$WORK/vdc" rev-parse HEAD)"
CCV_SHA="$(git -C "$WORK/ccv" rev-parse HEAD)"
echo "[2/3] hash-level: verifier-divergence-corpus manifest.sha256 vs bytes"
( cd "$WORK/vdc" && sha256sum -c manifest.sha256 --quiet ) && VDC_PASS=true || VDC_PASS=false
VDC_N="$(wc -l < "$WORK/vdc/manifest.sha256" | tr -d ' ')"
echo "[3/3] vector-level: ccs-conformance-vectors independent checker"
CK_OUT="$(python3 "$WORK/ccv/checkers/independent_checker.py" "$WORK/ccv/vectors/v1.4.0-conformance/" 2>&1)" && CK_PASS=true || CK_PASS=false
CK_CASES="$(printf '%s' "$CK_OUT" | grep -oE 'Cases:[[:space:]]+[0-9]+/[0-9]+' | head -1)"
CK_RCPT="$(printf '%s' "$CK_OUT" | grep -oE 'Receipts verified:[[:space:]]+[0-9]+/[0-9]+' | head -1)"
ALL=$([ "$VDC_PASS" = true ] && [ "$CK_PASS" = true ] && echo true || echo false)
cat > "$REPORT" <<JSON
{
  "run_utc": "$STAMP",
  "artifacts": [
    {"name": "verifier-divergence-corpus", "pinned_commit": "$VDC_SHA",
     "check": "sha256sum -c manifest.sha256", "entries": $VDC_N, "result": "$VDC_PASS"},
    {"name": "ccs-conformance-vectors/v1.4.0-conformance", "pinned_commit": "$CCV_SHA",
     "check": "independent_checker.py", "summary": {"cases": "$CK_CASES", "receipts": "$CK_RCPT"}, "result": "$CK_PASS"}
  ],
  "overall": "$ALL",
  "note": "Rerun any time; results must match published verdicts. Disagreement = file an issue with this report attached."
}
JSON
cat "$REPORT"
[ "$ALL" = true ] && echo "REPRODUCTION: PASS" || { echo "REPRODUCTION: FAIL — attach verification-report.json to an issue"; exit 1; }
