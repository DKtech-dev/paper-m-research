#!/bin/bash
# PREREG-W2 out-of-sample workloads (written after the PREREG-W runs, before any of these ran under Falco).
# Usage: workloads2.sh <workdir> <name>. Offline, benign, no privilege changes.
set -u
W=$1; N=$2; rm -rf "$W"; mkdir -p "$W"; cd "$W"; export HOME=$W LC_ALL=C
case $N in
  fileops)  # copy, move, link, install, compare, find, disk usage
    mkdir -p a/b/c; for i in 1 2 3 4 5 6; do seq 1 $((i*10)) > a/b/f$i.txt; done; echo top > a/top.txt
    cp -r a copy && mv copy/top.txt copy/moved.txt && ln -s ../a/top.txt copy/link.txt && install -m 0644 a/top.txt inst.txt
    diff -r a copy > diff.out; du -s a copy > du.out; find a -name '*.txt' -exec cat {} + > all.out; cmp a/b/f1.txt copy/b/f1.txt && echo same > cmp.out ;;
  perl)     # perl script: file I/O, system() and backticks with shell redirection
    seq 1 40 > in.txt
    perl -e 'open(my $i,"<","in.txt") or die; my $s=0; $s+=$_ while <$i>; close $i;
             open(my $o,">","sum.out") or die; print $o "$s\n"; close $o;
             system("sort -nr in.txt > rev.out"); my $c=`wc -l < in.txt`; open(my $p,">>","sum.out"); print $p $c; close $p;
             open(my $q,"-|","cat","in.txt"); my @l=<$q>; close $q; open(my $r,">","n.out"); print $r scalar(@l),"\n"; close $r;' ;;
  edit)     # in-place editing and pipelines: sed -i, sort -o, tee, xargs, split, patch
    for i in 1 2 3; do seq 1 30 > e$i.txt; done
    sed -i 's/1/one/' e1.txt; sort -r -o e2.txt e2.txt; cat e3.txt | tee t1.out | grep 2 > t2.out
    ls e*.txt | xargs wc -l > wc.out; split -l 10 e3.txt part_; cat part_* > joined.out
    cp e3.txt e3.orig; sed -i 's/5/five/' e3.txt; diff -u e3.orig e3.txt > e3.patch; cp e3.orig e3.new; patch -s e3.new < e3.patch ;;
  makerec)  # recursive make with shell recipes that redirect
    mkdir -p sub; printf 'all:\n\t$(MAKE) -s -C sub\n\tcat sub/out.txt > top.out\n' > Makefile
    printf 'out.txt: in.txt\n\tsort -n < in.txt > out.txt\n\twc -l out.txt >> log.txt 2>&1\n' > sub/Makefile
    seq 30 -1 1 > sub/in.txt; make -s ;;
  zip)      # archive with zip/unzip and file(1) inspection
    mkdir z; for i in 1 2 3 4; do seq 1 $((i*25)) > z/z$i.txt; done
    zip -qr z.zip z && mkdir u && unzip -q z.zip -d u && file u/z/* > file.out && m4 <<< 'define(X,1)X' > m4.out ;;
esac
