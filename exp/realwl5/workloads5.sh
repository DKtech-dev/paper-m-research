#!/bin/bash
# PREREG-W5 workloads (W3/W4 programs plus `net`). Usage: workloads3.sh prepare|run <workdir> <name>
# `prepare` (NOT traced or probed): remove the previous tree, create inputs.
# `run` (traced, clean environment, PATH=/usr/local/bin:/usr/bin:/bin): only the program activity itself.
# Programs 1-11 are the PREREG-W/W2 programs with their setup moved into `prepare`. Programs 12-15 run
# third-party code paths through standard commands: python -m venv (ensurepip), pip wheel of a local
# package (replaced before any run by python -m zipapp: setuptools on this host cannot build wheels), python -m compileall over a copy of pip's sources, and git's local clone/gc/fsck/archive.
set -u
M=$1; W=$2; N=$3
export GIT_AUTHOR_NAME=wl GIT_AUTHOR_EMAIL=wl@example.invalid GIT_COMMITTER_NAME=wl GIT_COMMITTER_EMAIL=wl@example.invalid
export GIT_CONFIG_NOSYSTEM=1 LC_ALL=C HOME=$W
if [ "$M" = prepare ]; then
  rm -rf "$W"; mkdir -p "$W"; cd "$W"
  case $N in
    build) mkdir src; for i in 1 2 3 4 5; do printf 'int f%d(int x){return x*%d;}\n' $i $i > src/f$i.c; done
      printf '#include <stdio.h>\nint f1(int);int f2(int);int f3(int);int f4(int);int f5(int);\nint main(void){printf("%%d\\n",f1(1)+f2(2)+f3(3)+f4(4)+f5(5));return 0;}\n' > src/main.c
      printf 'CFLAGS=-O1 -pipe\nOBJ=$(patsubst %%.c,%%.o,$(wildcard src/*.c))\napp: $(OBJ)\n\t$(CC) -o $@ $(OBJ)\nclean:\n\trm -f app src/*.o\n' > Makefile ;;
    git) mkdir repo; for i in $(seq 1 8); do echo "line $i" > repo/f$i.txt; done ;;
    shell) for i in 1 2 3; do seq 1 50 > in$i.txt; done ;;
    archive) mkdir data; for i in $(seq 1 10); do seq 1 $((i*20)) > data/d$i.txt; done; sha256sum data/* > sums.txt ;;
    python) seq 1 100 > nums.txt ;;
    text) seq 1 300 > a.txt ;;
    fileops) mkdir -p a/b/c; for i in 1 2 3 4 5 6; do seq 1 $((i*10)) > a/b/f$i.txt; done; echo top > a/top.txt ;;
    perl) seq 1 40 > in.txt ;;
    edit) for i in 1 2 3; do seq 1 30 > e$i.txt; done ;;
    makerec) mkdir -p sub; printf 'all:\n\t$(MAKE) -s -C sub\n\tcat sub/out.txt > top.out\n' > Makefile
      printf 'out.txt: in.txt\n\tsort -n < in.txt > out.txt\n\twc -l out.txt >> log.txt 2>&1\n' > sub/Makefile; seq 30 -1 1 > sub/in.txt ;;
    zip) mkdir z; for i in 1 2 3 4; do seq 1 $((i*25)) > z/z$i.txt; done ;;
    venv) : ;;
    zipapp) mkdir -p app/lib; printf 'import lib.m\nprint(lib.m.f())\n' > app/__main__.py; printf 'def f():\n    return 1\n' > app/lib/m.py; : > app/lib/__init__.py ;;
    compileall) cp -r /usr/lib/python3/dist-packages/pip src; find src -name '__pycache__' -prune -exec rm -rf {} + ;;
    net) seq 1 50 > data.txt ;;
    gitlocal) git init -q repo; cd repo; for i in $(seq 1 20); do echo "v$i" > f$((i % 5)).txt; git add -A; git commit -qm "c$i"; done ;;
  esac
  exit 0
fi
cd "$W"
case $N in
  build) make -s -j1 && ./app > run.out && make -s clean && make -s -j1 ;;
  git) cd repo && git init -q && git add . && git commit -qm one && git checkout -qb feature && echo change >> f3.txt && git commit -qam two
    git diff master feature > ../diff.out 2>/dev/null || git diff main feature > ../diff.out; git log --oneline > ../log.out; git status --short > ../status.out ;;
  shell) total=0; for f in in*.txt; do while read -r n; do total=$((total+n)); done < "$f"; done; echo "$total" > total.out
    { echo header; cat in1.txt; } > grouped.out
    cat <<'HD' > here.out
alpha
beta
HD
    sort -n in2.txt | uniq | tail -5 > tail.out; ( cd /tmp && pwd ) > sub.out; exec 3< in3.txt; read -r first <&3; exec 3<&-; echo "$first" > first.out
    while read -r line; do echo "$line" >> copy.out; done < in1.txt ;;
  archive) tar -cf data.tar data && gzip -k data.tar && mkdir out && tar -xzf data.tar.gz -C out && (cd out && sha256sum -c ../sums.txt > ../check.out) ;;
  python) python3 -I -c '
import subprocess, tempfile, os
with open("nums.txt") as f: s=sum(int(x) for x in f)
with open("sum.out","w") as o: o.write(str(s)+"\n")
with open("ls.out","w") as o: subprocess.run(["ls","-1","."],stdout=o,check=True)
with tempfile.NamedTemporaryFile("w",dir=".",delete=False) as t: t.write("x"); n=t.name
os.replace(n,"renamed.out")
subprocess.run(["sh","-c","sort -r nums.txt > rsort.out"],check=True)
' ;;
  text) awk '{print $1*2}' < a.txt > b.txt; grep -c 1 < b.txt > c.out; sed 's/1/one/' a.txt > d.out
    paste a.txt b.txt | sort -k2 -n -r | head -20 > e.out; wc -l < d.out > f.out; cut -c1-2 < e.out | tr 0-9 a-j > g.out ;;
  fileops) cp -r a copy && mv copy/top.txt copy/moved.txt && ln -s ../a/top.txt copy/link.txt && install -m 0644 a/top.txt inst.txt
    diff -r a copy > diff.out; du -s a copy > du.out; find a -name '*.txt' -exec cat {} + > all.out; cmp a/b/f1.txt copy/b/f1.txt && echo same > cmp.out ;;
  perl) perl -e 'open(my $i,"<","in.txt") or die; my $s=0; $s+=$_ while <$i>; close $i;
             open(my $o,">","sum.out") or die; print $o "$s\n"; close $o;
             system("sort -nr in.txt > rev.out"); my $c=`wc -l < in.txt`; open(my $p,">>","sum.out"); print $p $c; close $p;
             open(my $q,"-|","cat","in.txt"); my @l=<$q>; close $q; open(my $r,">","n.out"); print $r scalar(@l),"\n"; close $r;' ;;
  edit) sed -i 's/1/one/' e1.txt; sort -r -o e2.txt e2.txt; cat e3.txt | tee t1.out | grep 2 > t2.out
    ls e*.txt | xargs wc -l > wc.out; split -l 10 e3.txt part_; cat part_* > joined.out
    cp e3.txt e3.orig; sed -i 's/5/five/' e3.txt; diff -u e3.orig e3.txt > e3.patch; cp e3.orig e3.new; patch -s e3.new < e3.patch ;;
  makerec) make -s ;;
  zip) zip -qr z.zip z && mkdir u && unzip -q z.zip -d u && file u/z/* > file.out && m4 <<< 'define(X,1)X' > m4.out ;;
  venv) python3 -m venv env > venv.out 2>&1 ;;
  zipapp) python3 -m zipapp app -o app.pyz && python3 app.pyz > zipapp.out 2>&1 ;;
  compileall) python3 -m compileall -q src > compile.out 2>&1 ;;
  net) python3 -I -c '
import socket, os, array, selectors
# 1) descriptor passing over a Unix socket pair (SCM_RIGHTS), 20 times
a, b = socket.socketpair()
for i in range(20):
    fd = os.open("data.txt", os.O_RDONLY)
    a.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
    os.close(fd)
    msg, anc, flags, addr = b.recvmsg(1, socket.CMSG_LEN(4))
    got = array.array("i"); got.frombytes(anc[0][2][:4]); g = got[0]
    os.read(g, 10); os.close(g)
a.close(); b.close()
# 2) local UDP exchange, 200 datagrams
u1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u1.bind(("127.0.0.1", 0))
u2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u2.bind(("127.0.0.1", 0))
for i in range(200):
    u1.sendto(b"ping", u2.getsockname()); u2.recvfrom(16)
u1.close(); u2.close()
# 3) local TCP connect/accept with an epoll selector
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
sel = selectors.DefaultSelector()
c = socket.socket(); c.connect(srv.getsockname()); conn, _ = srv.accept()
sel.register(conn, selectors.EVENT_READ); c.sendall(b"hello"); sel.select(1); conn.recv(16)
sel.close(); conn.close(); c.close(); srv.close()
' > net.out 2>&1 ;;
  gitlocal) git clone -q --local repo clone2 && cd clone2 && git gc -q && git fsck --no-progress && git archive HEAD > ../a.tar ;;
esac
