#!/bin/bash
# COST2 workload: event-heavy ordinary activity (repeated shell redirection loops, builds, archives, git)
W=/tmp/cost2wl; rm -rf $W; mkdir -p $W; cd $W
R=/home/user/research_in/incoming/hist/exp/realwl
for i in $(seq 1 ${REPS:-20}); do
  for n in shell text build archive git; do bash $R/workloads.sh $W/$n $n >/dev/null 2>&1; done
done
for i in $(seq 1 15000); do exec 7< /etc/hostname; exec 7<&-; done
