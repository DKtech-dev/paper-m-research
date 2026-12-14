#!/bin/bash
# COST2 runner. Conditions: none, E1 (default rules, default base), E4 (default rules + repair), E8 (E4+fcntl,creat).
# Counterbalanced order: round r uses a rotation of the 4 conditions (Latin square, 8 rounds = 2 squares).
# Output: cost2.tsv  round  cond  falco_cpu_ticks  workload_wall_s
C=/home/user/research_in/incoming/hist/exp/config; F=/home/user/research_in/tools/falco-0.45.2-x86_64
SHIM=/home/user/research_in/paperM/exp/fcx2/memlock_shim.so; PLUG=$F/usr/share/falco/plugins/libcontainer.so
H=$(dirname $(readlink -f $0)); OUT=$H/cost2.tsv; : > $OUT; mkdir -p /tmp/fcx; chmod 1777 /tmp/fcx
ORD=(none E1 E4 E8); bash $H/workload.sh   # untimed warm-up
for r in 1 2 3 4 5 6 7 8; do
  for j in 0 1 2 3; do
    k=$(( (j + r - 1) % 4 )); [ $r -gt 4 ] && k=$(( (3 - j + r) % 4 )); Cn=${ORD[$k]}; FP=""
    if [ $Cn != none ]; then
      O=""; [ $Cn = E4 ] && O="-o base_syscalls.repair=true"; [ $Cn = E8 ] && O="-o base_syscalls.repair=true $(cat $H/../realwl/remedy_E8_opts.txt)"
      env LD_PRELOAD=$SHIM $F/usr/bin/falco -c $F/etc/falco/falco.yaml -r $C/rules/falco_rules_0.45.2_shipped.yaml -r $C/rules/fcx2_rules.yaml \
        -o engine.kind=modern_ebpf -o load_plugins[]=container -o plugins[0].library_path=$PLUG -o json_output=true \
        -o stdout_output.enabled=true -o file_output.enabled=false -o syslog_output.enabled=false -o log_level=info $O \
        > /tmp/cost2_falco.out 2> /tmp/cost2_falco.err &
      FP=$!
      for i in $(seq 1 120); do : > /tmp/fcx/m_ready_c2_$i; sleep 1; grep -q m_ready_c2_ /tmp/cost2_falco.out && break; done; sleep 2
    fi
    c0=0; [ -n "$FP" ] && c0=$(awk '{print $14+$15}' /proc/$FP/stat)
    t0=$(date +%s.%N); bash $H/workload.sh; t1=$(date +%s.%N)
    c1=0; [ -n "$FP" ] && { sleep 2; c1=$(awk '{print $14+$15}' /proc/$FP/stat); kill $FP; wait $FP 2>/dev/null; }
    printf "%s\t%s\t%s\t%.2f\n" $r $Cn $((c1 - c0)) $(echo "$t1 - $t0" | bc) | tee -a $OUT
  done
done
