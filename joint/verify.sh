#!/bin/bash
# Offline only, from the project root. Optionally provide the folder of public summary inputs.
set -euo pipefail
python3 -IB joint/source.py | cmp - joint/urls.txt
python3 -IB joint/analyze.py | cmp - joint/results.csv
python3 -IB joint/recount.py
python3 -IB joint/summary.py | cmp - joint/summary.txt
python3 -IB joint/pack.py | cmp - joint/pack.txt
python3 -IB joint/audit.py | cmp - joint/audit.txt
python3 -IB joint/endpoint_check.py | cmp - joint/endpoint_check.txt
python3 -IB joint/vector.py | cmp - joint/vector.txt
if [[ $# == 1 ]];then
  (cd "$1"; sha256sum --quiet -c "$OLDPWD/joint/sources.sha256";sha256sum --quiet -c "$OLDPWD/external/sources.sha256")
fi
python3 -IB joint/transfer.py "$@" | cmp - joint/transfer.txt
python3 -IB joint/challenge.py "$@" | cmp - joint/challenge.txt
python3 -IB joint/tool.py
echo 'Joint-count verification passed'
