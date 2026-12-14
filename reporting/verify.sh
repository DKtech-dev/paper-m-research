#!/bin/bash
set -euo pipefail
root=$(realpath "${1:-public-inputs}")
for x in external/sources joint/sources reporting/sources reporting/validation;do
 (cd "$root";sha256sum --quiet -c "$OLDPWD/$x.sha256")
done
export OPENBLAS_NUM_THREADS=1
python3 -IB reporting/urls.py | cmp - reporting/urls.txt
python3 -IB reporting/select_old.py | cmp - reporting/validation_urls.txt
python3 -IB reporting/control.py
for x in general envelope;do python3 -IB reporting/$x.py | cmp - reporting/$x.txt;done
cut -d, -f1-38 reporting/latest.csv | cmp - reporting/tables.csv
python3 -IB reporting/replay.py "$root"
python3 -IB reporting/certificate.py | cmp - reporting/certificate.csv
python3 -IB reporting/delay_check.py | cmp - reporting/delay_check.txt
echo 'All reporting checks passed'
