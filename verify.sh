#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export OPENBLAS_NUM_THREADS=1
sha256sum --quiet -c SHA256SUMS
python3 -IB reporting/control.py
for name in general envelope delay_check; do
    python3 -IB "reporting/$name.py" | cmp - "reporting/$name.txt"
done
python3 -IB reporting/offline.py
python3 -IB reporting/certificate.py | cmp - reporting/certificate.csv
bash external/verify.sh
bash joint/verify.sh
echo "All offline snapshot checks passed"
