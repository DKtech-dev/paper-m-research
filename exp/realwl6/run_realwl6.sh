#!/bin/bash
# PREREG-W5 runner (W4 runner with E1 E4 E9 ES, the net program, recvmsg traced) (W3 runner with configs E1 E4 E8 E9, PATH=/usr/bin:/bin, launch2 honouring STDIO=file|pipe): several Falco instances observe the SAME executions (same-run pairing).
# Usage: run_realwl3.sh <label> <workload...>   (configs from $CFGS, default "E1 E3 E4 E8")
# Each workload: untraced `prepare` (setup outside the probed session), then traced `run` under a clean environment.
set -u
H=/home/user/research_in/incoming/hist/exp/realwl5; H6=$(dirname $(readlink -f $0)); C=/home/user/research_in/incoming/hist/exp/config; RW=$H/../realwl
F=/home/user/research_in/tools/falco-0.45.2-x86_64; SHIM=/home/user/research_in/paperM/exp/fcx2/memlock_shim.so
PLUG=$F/usr/share/falco/plugins/libcontainer.so; LBL=$1; shift; CFGS=${CFGS:-"E1 ES ALL"}
OUT=$H6/runs/$LBL; mkdir -p $OUT /tmp/fcx; chmod 1777 /tmp/fcx; find /tmp/fcx -mindepth 1 -delete
declare -A FP
for E in $CFGS; do
  R="-r $C/rules/fcx2_rules.yaml -r $C/rules/fcx2_fd_rule.yaml -r $H/probes.yaml"; O=""
  case $E in
    E0) ;; E1) R="-r $C/rules/falco_rules_0.45.2_shipped.yaml $R" ;;
    E3) O="-o base_syscalls.repair=true" ;;
    E4) R="-r $C/rules/falco_rules_0.45.2_shipped.yaml $R"; O="-o base_syscalls.repair=true" ;;
    E8) R="-r $C/rules/falco_rules_0.45.2_shipped.yaml $R"; O="-o base_syscalls.repair=true $(cat $RW/remedy_E8_opts.txt)" ;;
    E9) R="-r $C/rules/falco_rules_0.45.2_shipped.yaml $R"; O="-o base_syscalls.repair=true $(cat $H/../realwl4/remedy_E9_opts.txt)" ;;
    ES) R="-r $C/rules/falco_rules_0.45.2_shipped.yaml $R"; O="$(cat $H/remedy_ES_opts.txt)" ;;
    ALL) R="-r $C/rules/falco_rules_0.45.2_shipped.yaml $R"; O="$(cat $H/remedy_ALL_opts.txt)" ;;
  esac
  mkdir -p $OUT/$E
  env LD_PRELOAD=$SHIM $F/usr/bin/falco -c $F/etc/falco/falco.yaml $R -o engine.kind=modern_ebpf \
    -o load_plugins[]=container -o plugins[0].library_path=$PLUG -o json_output=true \
    -o stdout_output.enabled=true -o file_output.enabled=false -o syslog_output.enabled=false \
    -o log_level=info -o log_stderr=true $O > $OUT/$E/falco.out 2> $OUT/$E/falco.err &
  FP[$E]=$!
done
for i in $(seq 1 600); do : > /tmp/fcx/m_ready_x_$i; sleep 1; ok=1
  for E in $CFGS; do grep -q "m_ready_x_" $OUT/$E/falco.out 2>/dev/null || ok=0; done; [ $ok = 1 ] && break; done
[ $ok = 1 ] || { echo "not ready"; kill ${FP[@]}; exit 1; }
sleep 3
for W in "$@"; do
  WD=${WLROOT:-/tmp/realwl6}/$W
  bash $H/workloads5.sh prepare $WD $W > $OUT/$W.prepare.log 2>&1
  env -i STDIO=${STDIO:-file} PATH=/usr/bin:/bin HOME=$WD LC_ALL=C TERM=dumb setsid strace -f -y -qq -o $OUT/$W.strace \
    -e trace=$(cat $H/traceset5.txt) $H/launch2 $OUT/$W.log /usr/bin/bash $H/workloads5.sh run $WD $W
  echo "$W rc=$?" >> $OUT/rc.txt; sleep ${PAUSE:-3}
done
want=$(cat $OUT/*.strace | grep -cE '(^|[^a-z_])close\([0-9]+.*\) += 0$|<\.\.\. close resumed>.*= 0$')
for i in $(seq 1 240); do ok=1; for E in $CFGS; do [ $(grep -c '"rule":"realwl close probe"' $OUT/$E/falco.out) -ge $want ] || ok=0; done; [ $ok = 1 ] && break; sleep 1; done
sleep 2; kill ${FP[@]}; wait
for E in $CFGS; do grep -A1 'Syscall event drop' $OUT/$E/falco.err | head -4 > $OUT/$E/drops.txt
  echo "$E: close probes=$(grep -c '"rule":"realwl close probe"' $OUT/$E/falco.out) open probes=$(grep -c '"rule":"realwl open probe"' $OUT/$E/falco.out) want~=$want drops: $(grep -o 'detected: [0-9]*' $OUT/$E/drops.txt | head -1)"; done
