#!/bin/bash
# Orchestrates the PREREG-C runs. For each configuration: start Falco 0.45.2 (this script's own child),
# wait until a readiness marker is reported, run the benign workloads, wait for alerts, stop that Falco.
# Usage: run_config.sh <run-label> <config ids...>
set -u
D=/home/user/research_in/incoming/hist/exp/config; H5=/home/user/research_in/incoming/hist/exp/realwl5
F=${FALCO_DIR:-/home/user/research_in/tools/falco-0.45.2-x86_64}
X=${FCX2_BIN:-/tmp/claude-0/s/176678776345/scratchpad/fcx2}
SHIM=${SHIM-/home/user/research_in/paperM/exp/fcx2/memlock_shim.so}
PLUG=$F/usr/share/falco/plugins/libcontainer.so
LBL=$1; shift; PACE0=${FCX2_PACE_US:-300}
MIN=""; for s in clone clone3 fork vfork execve execveat close; do MIN="$MIN -o base_syscalls.custom_set[]=$s"; done
for C in "$@"; do
  R="-r $D/rules/fcx2_rules.yaml -r $D/rules/fcx2_fd_rule.yaml"; O=""
  case $C in
    E0) ;;
    E1) R="-r $D/rules/falco_rules_0.45.2_shipped.yaml $R" ;;
    E2) R="-r $D/rules/falco_rules_0.45.2_shipped.yaml -r $D/rules/falco-incubating_rules.yaml $R" ;;
    E3) O="-o base_syscalls.repair=true" ;;
    E4) R="-r $D/rules/falco_rules_0.45.2_shipped.yaml $R"; O="-o base_syscalls.repair=true" ;;
    E5) O="$MIN" ;;
    E6) O="-o base_syscalls.repair=true $(cat $D/remedy_E6_opts.txt)" ;;
    ES) R="-r $D/rules/falco_rules_0.45.2_shipped.yaml $R"; O="$(cat $H5/remedy_ES_opts.txt)" ;;
  esac
  PLUGOPT=""; [ -f "$PLUG" ] && PLUGOPT="-o load_plugins[]=container -o plugins[0].library_path=$PLUG"
  # Repeat rule (as in PREREG.md §5): a run with event drops is repeated, with slower harness pacing
  # (pacing changes neither kernel semantics nor the capture set). Failed attempts are kept as evidence.
  export FCX2_PACE_US=${FCX2_PACE_US:-300}; ATT=1
  while :; do
  OUT=$H5/grid_runs/$LBL/$C; mkdir -p $OUT; mkdir -p /tmp/fcx; chmod 1777 /tmp/fcx; find /tmp/fcx -mindepth 1 -delete
  env LD_PRELOAD=$SHIM $F/usr/bin/falco -c $F/etc/falco/falco.yaml $R -o engine.kind=modern_ebpf \
     $PLUGOPT -o json_output=true \
     -o stdout_output.enabled=true -o file_output.enabled=false -o syslog_output.enabled=false \
     -o log_level=info -o log_stderr=true $O > $OUT/falco.out 2> $OUT/falco.err &
  FP=$!
  ok=0
  for i in $(seq 1 ${READY_TIMEOUT:-600}); do
    : > /tmp/fcx/m_ready_${C}_$i; sleep 1
    if grep -q "m_ready_${C}_" $OUT/falco.out 2>/dev/null; then ok=1; break; fi
    kill -0 $FP 2>/dev/null || break
  done
  if [ $ok != 1 ]; then echo "$C: Falco not ready"; kill $FP 2>/dev/null; wait $FP; break; fi
  if [ "${WL:-full}" = "fd2" ]; then
    $X fdcls2 20 $C > $OUT/fd2_truth.tsv
    for i in $(seq 1 60); do
      [ $(grep -c '"rule":"fcx2 fd probe"' $OUT/falco.out) -ge 80 ] && break; sleep 1
    done
  else
  $X grid > $OUT/grid_truth.tsv
  $X kcls 20 $C > $OUT/kcls_truth.tsv
  $X n1x 20 $C > $OUT/n1x_truth.tsv
  $X fdcls 20 $C > $OUT/fd_truth.tsv
  want=$((8964 + 140 + 40))
  for i in $(seq 1 ${DRAIN_TIMEOUT:-1200}); do
    n=$(grep -c '"rule":"fcx2 marker"' $OUT/falco.out); m=$(grep -c "m_ready_" $OUT/falco.out)
    [ $((n - m)) -ge $want ] && break; sleep 1
  done
  fi
  sleep 2
  kill $FP; wait $FP
  DR=$(grep -A1 'Syscall event drop' $OUT/falco.err | grep -o 'detected: [0-9]*' | head -1 | tr -dc 0-9)
  echo "$C: attempt=$ATT pace_us=$FCX2_PACE_US markers=$(( $(grep -c '"rule":"fcx2 marker"' $OUT/falco.out) - $(grep -c m_ready_ $OUT/falco.out) )) fdprobes=$(grep -c '"rule":"fcx2 fd probe"' $OUT/falco.out) drops=detected: ${DR:-?}"
  if [ "${DR:-1}" = "0" ] || [ $ATT -ge ${MAX_ATTEMPTS:-3} ]; then break; fi
  rm -rf $D/runs/$LBL/${C}_attempt$ATT; mv $OUT $D/runs/$LBL/${C}_attempt$ATT
  ATT=$((ATT + 1)); FCX2_PACE_US=$((FCX2_PACE_US * 4))
  done
  export FCX2_PACE_US=${PACE0:-300}
done
