#!/bin/bash
# From the repository root. No network or browser execution.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
sha256sum --quiet -c external/SHA256SUMS
t=$(mktemp -d)
trap 'rm -r -- "$t"' EXIT
if [[ $# -gt 0 ]]; then
    root=$(realpath "$1")
    (cd "$root"; sha256sum --quiet -c "$OLDPWD/external/sources.sha256")
    python3 -IB external/check.py "$root"
    python3 -IB external/extract.py "$root" "$t/new.gz" | cmp - external/extract.txt
    cmp <(gzip -dc "$t/new.gz") <(gzip -dc external/coded.json.gz)
fi
python3 -IB external/analyze.py | cmp - external/results.csv
python3 -IB external/check.py | cmp - external/check.txt
cp external/{sensitivity.py,check.py,coded.json.gz,results.csv,specs.txt} "$t"
python3 "$t/sensitivity.py" | cmp - external/summary.txt
for x in coverage influence; do cmp "$t/$x.csv" "external/$x.csv"; done
python3 -B external/budget.py | cmp - external/budget.csv
echo 'External transfer checks passed'
