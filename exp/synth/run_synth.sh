#!/bin/sh
# Reproduce synth_shipped.json (Falco 0.45.2 / libs 0.26.1, shipped rules + test-harness rules + W4/W5 probes).
# Usage (from exp/synth): ./run_synth.sh <libs-0.26.1 source tree> [out.json]
# The libs tree is the public falcosecurity/libs tag 0.26.1 (only parsers.cpp and event_table.c are read).
set -e
L=$1; OUT=${2:-synth_shipped.json}; C=../config/rules
python3 -I capsynth.py $C/falco_rules_0.45.2_shipped.yaml $C/fcx2_rules.yaml $C/fcx2_fd_rule.yaml ../realwl4/probes.yaml \
  --parsers $L/userspace/libsinsp/parsers.cpp --event-table $L/driver/event_table.c \
  --config E1=../realwl4/capture_E1.json --config E4=../realwl4/capture_E4.json --config ES=../realwl5/capture_ES.json > "$OUT"
