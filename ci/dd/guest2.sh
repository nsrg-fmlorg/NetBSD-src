#!/bin/sh
# guest2.sh, in the NetBSD 11.1 guest as root (2026-12-21, second run).
#   setup                 tools, user u1, kernels and the trunk chroot
#   install K             K at /netbsd
#   race K                (probe kernels) rmdir("x/y/..") paused in the gap, umount -f meanwhile
#   final K               dderr, ".." over NFS, stress 3 x 120 s
#   ld K N                stress 6 runs x 120 s (LOCKDEBUG kernel), boot number N
#   atf K                 the ATF set of 2026-12-18 in the trunk chroot
PATH=/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/bin; export PATH
H=$(cd $(dirname $0) && pwd)
say() { echo; echo "== $*"; }
check() {
	sysctl -n kern.version | head -1; uptime
	[ "$(sha256 -q /netbsd)" = "$(sha256 -q /root/dd/netbsd.$1)" ] || { echo "/netbsd is not $1: stop"; exit 1; }
}
mkffs() {	# mkffs VND IMG DIR
	umount $3 2>/dev/null; vndconfig -u $1 2>/dev/null
	dd if=/dev/zero of=$2 bs=1m count=64 2>/dev/null
	vndconfig -c $1 $2 && newfs /dev/r${1}a >/dev/null && mkdir -p $3 && mount /dev/${1}a $3
}
stress() {	# stress SECS OPS
	mkffs vnd2 /var/tmp/img2 /mnt/ffs || exit 1
	mkdir -p /mnt/ffs/s/a/b; chown -R u1:users /mnt/ffs/s; chmod 777 /mnt/ffs/s /mnt/ffs/s/a /mnt/ffs/s/a/b
	echo "-- ops $2, 8 procs as u1, $1 s"
	timeout $(( $1 * 3 + 120 )) su u1 -c "/root/dd/stress2 /mnt/ffs/s 8 $1 $(id -u u1) 60 $2" >/root/dd/s.out 2>&1; echo "stress exit $?"
	grep -vE '^progress' /root/dd/s.out | tail -6
	umount /mnt/ffs; vndconfig -u vnd2
}
case $1 in
setup)
	uname -a
	mkdir -p /root/dd && cd /root/dd
	cc -O -Wall -o stress2 $H/stress2.c && cc -O -Wall -o dderr $H/dderr.c && cc -O -Wall -o ddprobe $H/ddprobe.c || exit 1
	cc -g -std=gnu99 -w -DNETMODE -o nfsprobe $H/nfsprobe3.c -lpthread || exit 1
	id u1 >/dev/null 2>&1 || useradd -m -s /bin/sh u1
	[ -f /netbsd.11 ] || cp -p /netbsd /netbsd.11
	cp $H/k/netbsd.* /root/dd/; sha256 /root/dd/netbsd.*
	if [ -f $H/k/dest.tgz ]; then
		mkdir -p /var/tmp/r && tar -C /var/tmp/r -xzpf $H/k/dest.tgz && echo "chroot ready"
		cp $H/k/librumpvfs.so.0.0 /root/dd/librumpvfs.fix
		cp /var/tmp/r/usr/lib/librumpvfs.so.0.0 /root/dd/librumpvfs.stock
		sha256 /root/dd/librumpvfs.*
	fi
	;;
install)
	cp /root/dd/netbsd.$2 /netbsd.new && mv /netbsd.new /netbsd && sync; sha256 /netbsd
	;;
race)
	check $2
	say "race probe on $2: rmdir(\"x/y/..\") pauses 5 s after unlocking x/y; umount -f 1 s in"
	mkffs vnd1 /var/tmp/img1 /mnt/r || exit 1
	mkdir -p /mnt/r/x/y
	/root/dd/ddprobe /mnt/r > /root/dd/probe.out 2>&1 &
	pp=$!
	sleep 1
	t0=$(date +%s); umount -f /mnt/r; echo "umount -f rc=$? after $(( $(date +%s) - t0 )) s"
	wait $pp; cat /root/dd/probe.out
	sleep 2
	dmesg | grep -E 'ddprobe|panic|lockdebug|LOCKDEBUG|uaf|freed' | tail -10
	vndconfig -u vnd1
	uptime
	;;
final)
	check $2
	say "errno of the local \".\" and \"..\" forms (as u1, on FFS)"
	mkffs vnd1 /var/tmp/img1 /ex || exit 1
	chmod 777 /ex; mkdir -p /ex/e && chown u1 /ex/e
	su u1 -c "cd /ex/e && /root/dd/dderr"; rm -rf /ex/e
	say "\"..\" over NFS at the kernel nfsd (FFS export /ex)"
	printf '/ex -maproot=root -noresvport -noresvmnt\n' >/etc/exports
	rpcbind -l; sleep 1; mountd; nfsd -tun 4; sleep 2
	for tr in udp tcp; do
		echo "-- $tr"; rm -rf /ex/d /ex/f /ex/m /ex/g /ex/zz
		if [ $tr = tcp ]; then env TCP=1 /root/dd/nfsprobe ffs dotdot 2>&1 | grep -v '^\['
		else /root/dd/nfsprobe ffs dotdot 2>&1 | grep -v '^\['; fi
	done
	say "stress, 120 s each"
	for ops in 012345678 012345679 0123456789; do stress 120 $ops; done
	say "kernel after it"
	uptime; dmesg | grep -iE 'panic|assert|lockdebug' || echo "no panic, assert or lockdebug line in dmesg"
	;;
ld)
	check $2
	say "LOCKDEBUG boot $3: 6 runs"
	for ops in 0123456789 012345678 012345679 0123456789 012345678 012345679; do stress 120 $ops; done
	dmesg | grep -iE 'panic|assert|lockdebug|LOCKDEBUG|locking against|reversal' || echo "console: nothing"
	;;
atf)
	check $2
	R=/var/tmp/r
	mount | grep -q " $R/dev " || mount -t null /dev $R/dev
	mount | grep -q " $R/tmp " || mount -t tmpfs tmpfs $R/tmp
	case $2 in stock) cp /root/dd/librumpvfs.stock $R/usr/lib/librumpvfs.so.0.0;; *) cp /root/dd/librumpvfs.fix $R/usr/lib/librumpvfs.so.0.0;; esac
	sha256 $R/usr/lib/librumpvfs.so.0.0
	cp $H/atf-in.sh $R/var/tmp/atf-in.sh
	chroot $R sh /var/tmp/atf-in.sh
	cp $R/var/tmp/k/results /root/dd/atf-$2.res
	cat /root/dd/atf-$2.res
	;;
esac
