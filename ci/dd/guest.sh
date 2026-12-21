#!/bin/sh
# In the NetBSD 11.1 guest, as root.
#   guest.sh setup          tools, user, the stock 11.1 kernel kept aside
#   guest.sh install K      put kernel K (stock, v3, v4) at /netbsd
#   guest.sh test K         check K is the one booted, then the ".." cases
#   guest.sh after          after a panic: what the previous boot said
PATH=/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/bin; export PATH
H=$(cd $(dirname $0) && pwd)
say() { echo; echo "== $*"; }
case $1 in
setup)
	uname -a
	mkdir -p /root/dd && cd /root/dd
	cc -O -Wall -o stress2 $H/stress2.c && cc -O -Wall -o dderr $H/dderr.c || exit 1
	cc -g -std=gnu99 -w -DNETMODE -o nfsprobe $H/nfsprobe3.c -lpthread || exit 1
	id u1 >/dev/null 2>&1 || useradd -m -s /bin/sh u1
	[ -f /netbsd.11 ] || cp -p /netbsd /netbsd.11
	for k in stock v3 v4; do cp $H/k/netbsd.$k /root/dd/; done
	sha256 /root/dd/netbsd.*
	swapctl -l; sysctl kern.dump_on_panic; grep -E '^(savecore|dumpdev)' /etc/rc.conf /etc/defaults/rc.conf
	;;
install)
	cp /root/dd/netbsd.$2 /netbsd.new && mv /netbsd.new /netbsd && sync
	sha256 /netbsd
	;;
test)
	k=$2
	say "kernel $k"
	sysctl -n kern.version | head -1
	[ "$(sha256 -q /netbsd)" = "$(sha256 -q /root/dd/netbsd.$k)" ] || { echo "/netbsd is not $k: stop"; exit 1; }
	cmp -s /netbsd /netbsd.11 && { echo "the 11.1 kernel: stop"; exit 1; }
	uptime
	say "FFS on vnd, exported; tmpfs too"
	umount /ex 2>/dev/null; vndconfig -u vnd1 2>/dev/null
	dd if=/dev/zero of=/var/tmp/img1 bs=1m count=64 2>/dev/null
	vndconfig -c vnd1 /var/tmp/img1 && newfs /dev/rvnd1a >/dev/null || exit 1
	mkdir -p /ex /ext && mount /dev/vnd1a /ex && chmod 777 /ex
	mount | grep -q ' /ext ' || mount -t tmpfs -o -m777 tmpfs /ext
	printf '/ex -maproot=root -noresvport -noresvmnt\n' >/etc/exports
	pgrep -x rpcbind >/dev/null || rpcbind -l; sleep 1
	pgrep -x mountd >/dev/null && pkill -HUP -x mountd || mountd
	pgrep -x nfsd >/dev/null || nfsd -tun 4; sleep 2
	rpcinfo -p | grep -E '100003|100005' | head -4

	say "errno of the local \".\" and \"..\" forms (as u1, on FFS)"
	mkdir -p /ex/e && chown u1 /ex/e
	su u1 -c "cd /ex/e && /root/dd/dderr"
	rm -rf /ex/e

	if [ $k = v4 ]; then
		say "stress as u1 on FFS, the \"..\" operations in"
		for ops in 0123456789 012345678 012345679; do
			umount /mnt/ffs 2>/dev/null; vndconfig -u vnd2 2>/dev/null
			dd if=/dev/zero of=/var/tmp/img2 bs=1m count=64 2>/dev/null
			vndconfig -c vnd2 /var/tmp/img2 && newfs /dev/rvnd2a >/dev/null
			mkdir -p /mnt/ffs && mount /dev/vnd2a /mnt/ffs
			mkdir -p /mnt/ffs/s/a/b; chown -R u1:users /mnt/ffs/s; chmod 777 /mnt/ffs/s /mnt/ffs/s/a /mnt/ffs/s/a/b
			echo "-- ops $ops, 8 procs, 60 s"
			timeout 400 su u1 -c "/root/dd/stress2 /mnt/ffs/s 8 60 $(id -u u1) 30 $ops" >/root/dd/s.out 2>&1; echo "stress exit $?"
			grep -vE '^progress' /root/dd/s.out | tail -6
			umount /mnt/ffs; vndconfig -u vnd2
		done
	fi

	say "\"..\" over NFS at the kernel nfsd (FFS export /ex, udp then tcp)"
	sysctl -w ddb.onpanic=0 >/dev/null 2>&1; sysctl ddb.onpanic kern.dump_on_panic
	sync
	for tr in udp tcp; do
		echo "-- $tr"
		rm -rf /ex/d /ex/f /ex/m /ex/g /ex/zz
		if [ $tr = tcp ]; then env TCP=1 /root/dd/nfsprobe ffs dotdot 2>&1 | grep -v '^\['
		else /root/dd/nfsprobe ffs dotdot 2>&1 | grep -v '^\['; fi
	done
	say "kernel after it"
	uptime; dmesg | grep -iE 'panic|assert|locking against' || echo "no panic or assert in dmesg"
	;;
after)
	say "after the reboot"
	uptime; sysctl kern.boottime; sha256 /netbsd
	ls -l /var/crash 2>&1
	for c in /var/crash/netbsd.*.core*; do
		[ -f "$c" ] || continue
		case $c in *.gz) gunzip -f $c; c=${c%.gz};; esac
		n=${c#/var/crash/netbsd.}; n=${n%%.*}
		echo "== $c"; printf "dmesg\nbt\n" | crash -M $c -N /var/crash/netbsd.$n 2>&1 | grep -v '^$' | tail -60
	done
	say "message buffer (may hold the previous boot)"
	dmesg | grep -iE -B2 -A25 'panic|locking against' | head -80
	;;
esac
