#!/bin/bash
set -euo pipefail
umask 077
if [[ $# -gt 0 ]]; then public=$(realpath "$1");fi
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -r -- "$tmp"' EXIT
export FOREST_LIB="$tmp/forest.so" PEEL_LIB="$tmp/peel.so" FRONTIER_LIB="$tmp/frontier.so" PYTHONDONTWRITEBYTECODE=1
for f in forest peel frontier;do g++ -std=c++17 -O3 -fPIC -shared "$f.cpp" -o "$tmp/$f.so";done
check_table() { python3 "$1.py" "${@:3}" > "$tmp/$2"; cmp "$tmp/$2" "$2";echo "Matched $2"; }
check_table checks checks.txt
check_table transports delivery.csv
check_table replay replay.csv
check_table summary summary.txt
if [[ $# -gt 0 ]];then
  (cd "$public"; sha256sum -c "$OLDPWD/public.sha256")
  check_table inputs inputs.txt "$public" "$tmp/data.json"
  cmp "$tmp/data.json" data.json
  check_table additional additional.txt "$public"
  check_table framed framed.csv "$public"
  check_table semantics semantics.csv "$public"
  check_table certified certified.csv "$public"
  check_table witness witness.csv "$public"
  check_table frontier frontier.csv "$public" "$tmp/cores.csv"
  cmp cores.csv "$tmp/cores.csv"
  check_table compare compare.csv "$public"
  check_table dual dual.csv "$public"
  check_table measure measure.csv "$public" "$tmp/time.csv"
  check_table sparsebench sparse.csv "$public" "$tmp/sparse-time.csv"
fi
