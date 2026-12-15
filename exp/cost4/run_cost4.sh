#!/bin/bash
# COST4 runner: conditions none, E1, ES, ALL; COST2 workload (no UDP); Falco CPU in ns from schedstat; 8 rounds in two counterbalanced 4x4 Latin squares; one untimed warm-up.
# Output cost3.tsv: round cond falco_cpu_ticks workload_user_s workload_sys_s workload_wall_s
C=/home/user/research_in/incoming/hist/exp/config; F=/home/user/research_in/tools/falco-0.45.2-x86_64
SHIM=/home/user/research_in/paperM/exp/fcx2/memlock_shim.so; PLUG=$F/usr/share/falco/plugins/libcontainer.so
H=$(dirname $(readlink -f $0)); OUT=$H/cost4.tsv; : > $OUT; mkdir -p /tmp/fcx; chmod 1777 /tmp/fcx
ORD=(none E1 ES ALL); bash $H/../cost2/workload.sh
for r in 1 2 3 4 5 6 7 8; do
  for j in 0 1 2 3; do
    k=$(( (j + r - 1) % 4 )); [ $r -gt 4 ] && k=$(( (3 - j + r) % 4 )); Cn=${ORD[$k]}; FP=""
    if [ $Cn != none ]; then
      O=""; [ $Cn = ALL ] && O="$(cat $H/../realwl5/remedy_ALL_opts.txt)"; [ $Cn = ES ] && O="$(cat $H/../realwl5/remedy_ES_opts.txt)"
      env LD_PRELOAD=$SHIM $F/usr/bin/falco -c $F/etc/falco/falco.yaml -r $C/rules/falco_rules_0.45.2_shipped.yaml -r $C/rules/fcx2_rules.yaml \
        -o engine.kind=modern_ebpf -o load_plugins[]=container -o plugins[0].library_path=$PLUG -o json_output=true \
        -o stdout_output.enabled=true -o file_output.enabled=false -o syslog_output.enabled=false -o log_level=info $O \
        > /tmp/cost4_falco.out 2> /tmp/cost4_falco.err &
      FP=$!
      for i in $(seq 1 120); do : > /tmp/fcx/m_ready_c4_$i; sleep 1; grep -q m_ready_c4_ /tmp/cost4_falco.out && break; done; sleep 2
    fi
    c0=0; [ -n "$FP" ] && c0=$(cat /proc/$FP/task/*/schedstat | awk '{s+=$1} END{print s}')
    res=$(python3 -I -c '
import resource, subprocess, sys, time
t = time.time(); subprocess.run(["bash", sys.argv[1]]); w = time.time() - t
r = resource.getrusage(resource.RUSAGE_CHILDREN); print("%.2f\t%.2f\t%.2f" % (r.ru_utime, r.ru_stime, w))' $H/../cost2/workload.sh)
    c1=0; [ -n "$FP" ] && { sleep 2; c1=$(cat /proc/$FP/task/*/schedstat | awk '{s+=$1} END{print s}'); kill $FP; wait $FP 2>/dev/null; grep -o 'detected: [0-9]*' /tmp/cost4_falco.err | head -1 >> $H/drops.txt; }
    printf "%s\t%s\t%s\t%s\n" $r $Cn $((c1 - c0)) "$res" | tee -a $OUT
  done
done
