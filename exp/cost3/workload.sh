#!/bin/bash
# COST3 workload: mixed ordinary activity with substantial network I/O (descriptor-heavy shell, build, git, UDP/TCP).
W=/tmp/cost3wl; rm -rf $W; mkdir -p $W; cd $W
R=/home/user/research_in/incoming/hist/exp/realwl5
for i in 1 2 3 4 5; do
  for n in shell build git text fileops; do bash $R/workloads5.sh prepare $W/$n $n >/dev/null 2>&1; bash $R/workloads5.sh run $W/$n $n >/dev/null 2>&1; done
done
python3 -I -c '
import socket
u1=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u1.bind(("127.0.0.1",0)); u2=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u2.bind(("127.0.0.1",0))
d=u2.getsockname()
for i in range(40000): u1.sendto(b"x"*64,d); u2.recvfrom(128)
s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(1); c=socket.socket(); c.connect(s.getsockname()); k,_=s.accept()
for i in range(10000): c.sendall(b"y"*64); k.recv(64)
'
for i in $(seq 1 10000); do exec 7< /etc/hostname; exec 7<&-; done
