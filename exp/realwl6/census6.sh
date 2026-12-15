#!/bin/bash
# PREREG-W6 out-of-map census: the 16 programs once under UNFILTERED strace (no Falco running).
H=/home/user/research_in/incoming/hist/exp/realwl5; OUT=$(dirname $(readlink -f $0))/runs/census; mkdir -p $OUT
for W in "$@"; do WD=/tmp/realwl6c/$W
  bash $H/workloads5.sh prepare $WD $W > $OUT/$W.prepare.log 2>&1
  env -i STDIO=pipe PATH=/usr/bin:/bin HOME=$WD LC_ALL=C TERM=dumb setsid strace -f -y -qq -o $OUT/$W.strace $H/launch2 $OUT/$W.log /usr/bin/bash $H/workloads5.sh run $WD $W
  echo "$W rc=$?" >> $OUT/rc.txt
done
