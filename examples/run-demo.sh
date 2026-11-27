#!/usr/bin/env bash
# Run all vwt commands against the fake demo vaults.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT="examples/out"
mkdir -p "$OUT"

if command -v vwt >/dev/null 2>&1; then
  VWT=(vwt)
else
  VWT=(python3 -m vwt)
fi

echo "== inspect =="
"${VWT[@]}" inspect examples/demo-a.json

echo
echo "== dedupe (merge variants) =="
"${VWT[@]}" dedupe examples/demo-dupes.json \
  -o "$OUT/deduped.json" --merge-variants \
  --report "$OUT/dedupe-report.md" --force

echo
echo "== diff =="
"${VWT[@]}" diff examples/demo-a.json examples/demo-b.json \
  --report "$OUT/diff-report.md"

echo
echo "== sync =="
"${VWT[@]}" sync examples/demo-a.json examples/demo-b.json \
  -o "$OUT/merged.json" --report "$OUT/sync-report.md" --force

echo
echo "输出位于 $OUT/"
