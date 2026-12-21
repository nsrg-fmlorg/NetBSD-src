#!/bin/sh
# atf-in.sh: inside the trunk chroot (no kyua there).  atf-run per test
# program, which gives each case its own process group and timeout:
# fs/ffs all, lib/libc/sys all, kernel/t_* all, and from fs/vfs the
# programs that exercise lookup/rename/rmdir (every file system).
K=/var/tmp/k; rm -rf $K; mkdir -p $K; HOME=$K; export HOME
out=$K/results; : >$out
for d in fs/ffs lib/libc/sys kernel fs/vfs; do
	cd /usr/tests/$d || continue
	for p in t_*; do
		[ -x $p ] || continue
		if [ $d = fs/vfs ]; then case $p in t_vnops|t_renamerace|t_rmdirmacro|t_unpriv|t_vfsops) ;; *) continue;; esac; fi
		echo "$d/$p" >$K/cur
		atf-run $p 2>/dev/null | awk -v P="$d/$p" -F', ' '/^tc-end:/{print P ":" $2 " -> " $3}' >>$out
	done
done
sort -o $out $out
echo "cases: $(wc -l <$out)"; awk '{print $3}' $out | sort | uniq -c
