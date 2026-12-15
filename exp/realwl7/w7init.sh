#!/bin/bash
# W7 container init (runs as /work/w7bash inside the runc container).
H=/home/user/research_in/incoming/hist/exp/realwl5
cd /work
for W in shell text fileops python edit makerec; do
  /work/w7bash $H/workloads5.sh prepare /work/wl/$W $W > /work/$W.prepare.log 2>&1
  /work/w7bash $H/workloads5.sh run /work/wl/$W $W > /work/$W.log 2>&1
done
# unshare: a program in a new mount and network namespace
unshare -m -n /work/w7bash $H/workloads5.sh run /work/wl/text text > /work/unshare_text.log 2>&1
# nested pivot_root: a new mount namespace whose root becomes /newroot (bind of /), then a program runs inside
unshare -m /work/w7bash -c 'mount --rbind / /newroot && mkdir -p /newroot/oldroot 2>/dev/null; cd /newroot && /usr/sbin/pivot_root . oldroot && cd / && /work/w7bash '$H'/workloads5.sh run /work/wl/shell shell > /work/pivot_shell.log 2>&1; umount -l /oldroot' > /work/pivot.log 2>&1
touch /work/INIT_DONE
sleep 60
