#!/bin/bash
# W7 runner: E1, ES, ALL observe the same runc container session (same-run pairing).
set -u
H5=/home/user/research_in/incoming/hist/exp/realwl5; H=$(dirname $(readlink -f $0)); C=/home/user/research_in/incoming/hist/exp/config
F=/home/user/research_in/tools/falco-0.45.2-x86_64; SHIM=/home/user/research_in/paperM/exp/fcx2/memlock_shim.so
PLUG=$F/usr/share/falco/plugins/libcontainer.so; LBL=$1; CFGS="E1 ES ALL"; B=/tmp/w7/bundle
OUT=$H/runs/$LBL; mkdir -p $OUT /tmp/fcx; chmod 1777 /tmp/fcx; find /tmp/fcx -mindepth 1 -delete
rm -rf /tmp/w7 && mkdir -p $B && (cd $B && runc spec) && python3 -I $H/make_bundle.py $B > $OUT/bundle.log
declare -A FP
for E in $CFGS; do
  R="-r $C/rules/falco_rules_0.45.2_shipped.yaml -r $C/rules/fcx2_rules.yaml -r $C/rules/fcx2_fd_rule.yaml -r $H/probes7.yaml"
  case $E in E1) O="" ;; ES) O="$(cat $H5/remedy_ES_opts.txt)" ;; ALL) O="$(cat $H5/remedy_ALL_opts.txt)" ;; esac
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
(cd $B && runc run w7c > $OUT/container.out 2> $OUT/container.err) &
for i in $(seq 1 900); do [ -e $B/work/INIT_DONE ] && break; sleep 1; done
runc exec w7c /work/w7bash $H5/workloads5.sh run /work/wl/fileops fileops > $OUT/exec_fileops.log 2>&1; echo "exec rc=$?" >> $OUT/rc.txt
runc kill w7c KILL; sleep 2; runc delete -f w7c 2>/dev/null
cp $B/work/*.log $OUT/ 2>/dev/null
prev=""; for i in $(seq 1 120); do cur=""; for E in $CFGS; do cur="$cur $(grep -c '"rule":"realwl close probe"' $OUT/$E/falco.out)"; done
  [ "$cur" = "$prev" ] && break; prev=$cur; sleep 5; done
kill ${FP[@]}; wait
for E in $CFGS; do grep -A1 'Syscall event drop' $OUT/$E/falco.err | head -4 > $OUT/$E/drops.txt
  echo "$E: close probes=$(grep -c '"rule":"realwl close probe"' $OUT/$E/falco.out) open probes=$(grep -c '"rule":"realwl open probe"' $OUT/$E/falco.out) drops: $(grep -o 'detected: [0-9]*' $OUT/$E/drops.txt | head -1)"; done
