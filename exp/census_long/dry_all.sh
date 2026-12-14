#!/bin/bash
# Longitudinal census dry runs: for each Falco release, print the final selected syscall set for
#   def      census rule only, default base set
#   rep      census rule only, base_syscalls.repair=true
#   rep_def  the release's own shipped default rules + census rule, repair=true
# No capture is started (--dry-run). Output: dry/<version>/dry_<cfg>.log
H=$(dirname $(readlink -f $0)); T=/home/user/research_in/tools; SHIM=/home/user/research_in/paperM/exp/fcx2/memlock_shim.so
for v in 0.35.1 0.36.2 0.37.1 0.38.2 0.39.2 0.40.0 0.41.3 0.42.0 0.43.0 0.44.1 0.45.2; do
  F=$T/falco-$v-x86_64; O=$H/dry/$v; mkdir -p $O
  SR=$F/etc/falco/falco_rules.yaml
  for c in def rep rep_def; do
    R="-r $H/census_rule.yaml"; X=""
    [ $c != def ] && X="-o base_syscalls.repair=true"
    [ $c = rep_def ] && R="-r $SR $R"
    PL=$F/usr/share/falco/plugins/libcontainer.so
    [ $c = rep_def ] && [ -f $PL ] && X="$X -o load_plugins[]=container -o plugins[0].library_path=$PL"
    env LD_PRELOAD=$SHIM $F/usr/bin/falco -c $F/etc/falco/falco.yaml $R -o log_level=debug -o log_stderr=true \
      --dry-run $X > $O/dry_$c.log 2>&1
    n=$(grep -o '([0-9]*) syscalls selected in total' $O/dry_$c.log | tail -1)
    echo "$v $c ${n:-NO-SET}"
  done
done
