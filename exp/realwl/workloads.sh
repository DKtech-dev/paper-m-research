#!/bin/bash
# PREREG-W ordinary workloads. Usage: workloads.sh <workdir> <name>
# Offline, deterministic inputs, no network, no privilege changes. Each workload is ordinary developer
# or administrator activity chosen before any measurement (see PREREG_REALWL.md).
set -u
W=$1; N=$2; rm -rf "$W"; mkdir -p "$W"; cd "$W"
export HOME=$W GIT_AUTHOR_NAME=wl GIT_AUTHOR_EMAIL=wl@example.invalid GIT_COMMITTER_NAME=wl GIT_COMMITTER_EMAIL=wl@example.invalid
export GIT_CONFIG_NOSYSTEM=1 LC_ALL=C
case $N in
  build)   # small C project built with make and gcc (with -pipe), then run
    mkdir src; for i in 1 2 3 4 5; do printf 'int f%d(int x){return x*%d;}\n' $i $i > src/f$i.c; done
    printf '#include <stdio.h>\nint f1(int);int f2(int);int f3(int);int f4(int);int f5(int);\nint main(void){printf("%%d\\n",f1(1)+f2(2)+f3(3)+f4(4)+f5(5));return 0;}\n' > src/main.c
    printf 'CFLAGS=-O1 -pipe\nOBJ=$(patsubst %%.c,%%.o,$(wildcard src/*.c))\napp: $(OBJ)\n\t$(CC) -o $@ $(OBJ)\nclean:\n\trm -f app src/*.o\n' > Makefile
    make -s -j1 && ./app > run.out && make -s clean && make -s -j1 ;;
  git)     # repository lifecycle: init, add, commit, branch, diff, log, status
    git init -q repo && cd repo && for i in $(seq 1 8); do echo "line $i" > f$i.txt; done
    git add . && git commit -qm one && git checkout -qb feature && echo change >> f3.txt && git commit -qam two
    git diff main feature > ../diff.out 2>/dev/null || git diff master feature > ../diff.out; git log --oneline > ../log.out; git status --short > ../status.out ;;
  shell)   # administrator-style bash script: loops over redirected files, here-docs, pipelines, subshells
    for i in 1 2 3; do seq 1 50 > in$i.txt; done
    total=0; for f in in*.txt; do while read -r n; do total=$((total+n)); done < "$f"; done; echo "$total" > total.out
    { echo header; cat in1.txt; } > grouped.out
    cat <<'HD' > here.out
alpha
beta
HD
    sort -n in2.txt | uniq | tail -5 > tail.out; ( cd /tmp && pwd ) > sub.out; exec 3< in3.txt; read -r first <&3; exec 3<&-; echo "$first" > first.out
    while read -r line; do echo "$line" >> copy.out; done < in1.txt ;;
  archive) # archive, compress, checksum, extract and verify
    mkdir data; for i in $(seq 1 10); do seq 1 $((i*20)) > data/d$i.txt; done
    tar -cf data.tar data && gzip -k data.tar && sha256sum data/* > sums.txt && mkdir out && tar -xzf data.tar.gz -C out && (cd out && sha256sum -c ../sums.txt > ../check.out) ;;
  python)  # python script: file I/O, subprocess with redirected output, temporary files
    seq 1 100 > nums.txt
    python3 -I -c '
import subprocess, tempfile, os
with open("nums.txt") as f: s=sum(int(x) for x in f)
with open("sum.out","w") as o: o.write(str(s)+"\n")
with open("ls.out","w") as o: subprocess.run(["ls","-1","."],stdout=o,check=True)
with tempfile.NamedTemporaryFile("w",dir=".",delete=False) as t: t.write("x"); n=t.name
os.replace(n,"renamed.out")
subprocess.run(["sh","-c","sort -r nums.txt > rsort.out"],check=True)
' ;;
  text)    # coreutils text processing with input and output redirection
    seq 1 300 > a.txt; awk '{print $1*2}' < a.txt > b.txt; grep -c 1 < b.txt > c.out; sed 's/1/one/' a.txt > d.out
    paste a.txt b.txt | sort -k2 -n -r | head -20 > e.out; wc -l < d.out > f.out; cut -c1-2 < e.out | tr 0-9 a-j > g.out ;;
esac
