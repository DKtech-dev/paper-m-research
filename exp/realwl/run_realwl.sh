#!/bin/bash
# PREREG-W runner (sandbox kernel 6.18). Usage: run_realwl.sh <label> <config> <workload...>
# One Falco instance per configuration; each workload runs as `setsid strace -f -y ... launch ... bash
# workloads.sh` so that every workload process shares the strace session (the probe's filter).
set -u
H=$(dirname $(readlink -f $0)); C=/home/user/research_in/incoming/hist/exp/config
F=/home/user/research_in/tools/falco-0.45.2-x86_64; SHIM=/home/user/research_in/paperM/exp/fcx2/memlock_shim.so
PLUG=$F/usr/share/falco/plugins/libcontainer.so; L=${LAUNCH:-$H/launch}; LBL=$1; E=$2; shift 2
R="-r $C/rules/fcx2_rules.yaml -r $C/rules/fcx2_fd_rule.yaml -r $H/close_rule.yaml"; O=""
case $E in
  E0) ;; E3) O="-o base_syscalls.repair=true" ;;
  E4) R="-r $C/rules/falco_rules_0.45.2_shipped.yaml $R"; O="-o base_syscalls.repair=true" ;;
  E6) O="-o base_syscalls.repair=true $(cat $C/remedy_E6_opts.txt)" ;;
  E8) R="-r $C/rules/falco_rules_0.45.2_shipped.yaml $R"; O="-o base_syscalls.repair=true $(cat $H/remedy_E8_opts.txt)" ;;
  *) echo "unknown config"; exit 2 ;;
esac
OUT=$H/runs/$LBL/$E; mkdir -p $OUT /tmp/fcx; chmod 1777 /tmp/fcx; find /tmp/fcx -mindepth 1 -delete
env LD_PRELOAD=$SHIM $F/usr/bin/falco -c $F/etc/falco/falco.yaml $R -o engine.kind=modern_ebpf \
  -o load_plugins[]=container -o plugins[0].library_path=$PLUG -o json_output=true \
  -o stdout_output.enabled=true -o file_output.enabled=false -o syslog_output.enabled=false \
  -o log_level=info -o log_stderr=true $O > $OUT/falco.out 2> $OUT/falco.err &
FP=$!; ok=0
for i in $(seq 1 600); do : > /tmp/fcx/m_ready_${E}_$i; sleep 1
  grep -q "m_ready_${E}_" $OUT/falco.out 2>/dev/null && { ok=1; break; }; kill -0 $FP 2>/dev/null || break; done
[ $ok = 1 ] || { echo "$E: not ready"; kill $FP; wait $FP; exit 1; }
sleep 2
for W in "$@"; do
  WD=${WLROOT:-/tmp/realwl}/$W
  if [ "$W" = pilot ]; then
    setsid strace -f -y -qq -o $OUT/$W.strace -e trace=$(cat $H/traceset.txt) $L $OUT/$W.log \
      bash -c 'cat /etc/hostname; sh -c "cat < /etc/hostname"; exec 3</etc/hostname; exec 3<&-; true'
  else
    setsid strace -f -y -qq -o $OUT/$W.strace -e trace=$(cat $H/traceset.txt) $L $OUT/$W.log bash $H/${WLFILE:-workloads.sh} $WD $W
  fi
  echo "$W rc=$?" >> $OUT/rc.txt
  sleep ${PAUSE:-3}
done
want=$(cat $OUT/*.strace | grep -cE '(^|[^a-z_])close\([0-9]+.*\) += 0$|<\.\.\. close resumed>.*= 0$')
for i in $(seq 1 180); do n=$(grep -c '"rule":"realwl close probe"' $OUT/falco.out); [ $n -ge $want ] && break; sleep 1; done
sleep 2; kill $FP; wait $FP
grep -A1 'Syscall event drop' $OUT/falco.err | head -4 > $OUT/drops.txt
echo "$E: probes=$(grep -c '"rule":"realwl close probe"' $OUT/falco.out) strace_closes~=$want drops: $(grep -o 'detected: [0-9]*' $OUT/drops.txt | head -1)"
