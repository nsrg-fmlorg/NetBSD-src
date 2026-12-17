#!/bin/sh
# In the NetBSD guest, as root.  guest.sh build | test | ext-prep
# Only the patched kernel and daemons are sent requests.  The stock 11.1
# kernel and daemons are never sent anything.
PATH=/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/bin:/root; export PATH
H=$(cd $(dirname $0) && pwd)
say() { echo; echo "== $*"; }
case $1 in
build)
	uname -a
	cd /root
	cp $H/netbsd /root/netbsd
	mkdir -p /root/bin /root/obj
	for d in rpcbind rpc.statd rpc.lockd mountd; do
		l=/root/log-build-$d.txt
		( cd $H/gsrc/usr.sbin/$d && make MAKEOBJDIRPREFIX=/root/obj NETBSDSRCDIR=$H/gsrc BSDSRCDIR=$H/gsrc MKMAN=no MKDEBUG=no MKIPSEC=yes USETOOLS=never obj dependall ) >$l 2>&1
		rc=$?; echo "$d rc=$rc warnings $(grep -c 'warning:' $l)"
		grep 'warning:' $l | head -5
		[ $rc = 0 ] || { tail -25 $l; echo "daemon build failed: stopping, nothing is tested on stock daemons"; exit 1; }
		f=$(find /root/obj -name $d -type f -perm -100 | head -1); [ -n "$f" ] || exit 1; cp $f /root/bin/
	done
	cc -O -Wall -o /root/nfst $H/nfst.c && cc -O -o /root/lk $H/lk.c
	cc -g -std=gnu99 -w -DNETMODE -o /root/nfsprobe $H/nfsprobe3.c -lpthread
	[ -f /netbsd.11 ] || cp -p /netbsd /netbsd.11
	cp /root/netbsd /netbsd.new && mv /netbsd.new /netbsd
	for d in rpcbind rpc.statd rpc.lockd mountd; do
		[ -f /usr/sbin/$d.11 ] || cp -p /usr/sbin/$d /usr/sbin/$d.11
		install -m 555 /root/bin/$d /usr/sbin/$d
	done
	ip=$(ifconfig -a | awk '$1=="inet" && $2!~/^127/{print $2; exit}' | cut -d/ -f1)
	grep -q nbself /etc/hosts || printf '%s nbself\n10.0.2.2 exthost\n' $ip >>/etc/hosts
	grep -q lockdbg /etc/syslog.conf || printf 'daemon.debug\t\t\t\t\t/var/log/lockdbg.log\n' >>/etc/syslog.conf
	: >>/var/log/lockdbg.log
	sync
	sha256 /netbsd /usr/sbin/rpcbind /usr/sbin/rpc.statd /usr/sbin/rpc.lockd /usr/sbin/mountd | tee /root/installed.sha
	;;
test)
	say "what is loaded"
	uname -a
	sha256 /netbsd /usr/sbin/rpcbind /usr/sbin/rpc.statd /usr/sbin/rpc.lockd /usr/sbin/mountd >/root/now.sha
	cmp /root/now.sha /root/installed.sha && echo "kernel and daemons are the built ones" || exit 1
	for d in rpcbind rpc.statd rpc.lockd mountd; do cmp -s /usr/sbin/$d /usr/sbin/$d.11 && { echo "$d is the stock one: stopping"; exit 1; }; done
	cmp -s /netbsd /netbsd.11 && { echo "stock kernel: stopping"; exit 1; }
	sysctl -n kern.version | head -1
	say "exports and daemons"
	/etc/rc.d/syslogd restart >/dev/null 2>&1
	mkdir -p /export /exportf /mnt/t /mnt/f /mnt/x
	mount | grep -q ' /export ' || mount -t tmpfs tmpfs /export
	printf '/export -maproot=root -noresvport -noresvmnt\n/exportf -maproot=root -noresvport -noresvmnt\n' >/etc/exports
	echo hello >/export/f; echo hello >/exportf/f; : >/export/g
	rpcbind -l; sleep 1
	mountd -p 47005; nfsd -tun 4; sleep 1
	(nohup rpc.statd -d >/root/statd.out 2>&1 &)
	sleep 2; rpc.lockd -d 1; date +%s >/root/lockd.started; sleep 2
	rpcinfo -p | grep -E 'program|100000|100005|100003|100021|100024'

	say "ordinary use through the NetBSD client: v2 and v3, udp and tcp, tmpfs and FFS"
	for e in /export /exportf; do for o in "-2" "-3" "-2 -T" "-3 -T"; do
		mount_nfs $o 127.0.0.1:$e /mnt/x || { echo "mount $o $e failed"; continue; }
		d=/mnt/x/w.$$; r=ok
		mkdir $d || r=mkdir
		dd if=/dev/urandom of=/root/rnd bs=64k count=160 2>/dev/null
		cp /root/rnd $d/big && cmp -s /root/rnd $d/big || r="$r cp/cmp"
		i=0; while [ $i -lt 300 ]; do : >$d/e$(printf %04d $i)-$(printf %0$(( (i % 3) * 60 + 1 ))d $i); i=$((i + 1)); done
		n=$(ls -f $d | wc -l | tr -d ' '); [ $n -eq 303 ] || r="$r ls=$n"
		ln -s big $d/sl && [ "$(readlink $d/sl)" = big ] || r="$r symlink"
		ln $d/big $d/hl || r="$r link"
		mv $d/hl $d/hl2 && chmod 600 $d/hl2 || r="$r rename/chmod"
		mkfifo $d/ff || r="$r mkfifo"
		dd if=/dev/zero of=$d/big bs=1 count=0 seek=10 2>/dev/null || r="$r truncate"
		rm -rf $d || r="$r rm"
		echo "  $e mount_nfs $o: $r"
		umount /mnt/x
	done; done
	mount -t nfs -o tcp 127.0.0.1:/export /mnt/t && mount -t nfs -o tcp 127.0.0.1:/exportf /mnt/f
	sh $H/g-local.sh

	say "the requests of the report, at the patched kernel (kernel nfsd, /ex exported)"
	mkdir -p /ex; printf '/ex -maproot=root -noresvport -noresvmnt\n' >>/etc/exports
	for fs in tmpfs ffs; do
		[ $fs = tmpfs ] && mount -t tmpfs -o -m777 tmpfs /ex
		[ $fs = ffs ] && { rm -rf /ex/*; chmod 777 /ex; }
		pkill -HUP -x mountd; sleep 2
		mkdir -p /ex/d && chmod 777 /ex/d; echo hello >/ex/f; chmod 666 /ex/f; echo hello >/ex/d/a
		for tr in udp tcp; do te=; [ $tr = tcp ] && te=TCP=1
			for t in mknod mknodall write readdir longname names gather v2symmode sym1024 rdperm $([ $tr = udp ] && echo leak); do
				echo "-- $fs $tr $t"
				[ $t = leak ] && vmstat -m | awk 'NR==1 || /pnbuf|pathbuf|namei/'
				env $te /root/nfsprobe $fs $t 2>&1 | grep -v '^\[' | head -60
				[ $t = leak ] && vmstat -m | awk '/pnbuf|pathbuf|namei/'
				[ $t = sym1024 ] && for f in /ex/L* /ex/M*; do [ -L $f ] && echo "  on $fs: $f target $(stat -f %z $f) bytes"; done
				rm -rf /ex/L* /ex/M* /ex/s1 /ex/p711 /ex/n3* /ex/n4* /ex/cdev /ex/v2dev /ex/e* 2>/dev/null
			done
			echo "-- $fs $tr errs (LINK with a directory as the source)"
			env $te LINKDIR=1 /root/nfsprobe $fs errs 2>&1 | grep -v '^\[' | head -40
		done
		[ $fs = tmpfs ] && { pkill -HUP -x mountd; sleep 1; umount /ex; }
	done
	say "mountd: UMNT with paths of 1023 and 1024 bytes (AUTH_NONE)"
	MNTPORT=47005 /root/nfsprobe tmpfs umnt 2>&1 | grep -v '^\[' ; MNTPORT=47005 TCP=1 /root/nfsprobe tmpfs umnt 2>&1 | grep -v '^\['
	sleep 1; pgrep -x mountd >/dev/null && echo "mountd still running" || echo "mountd GONE"
	say "statd: SM_UNMON_ALL from loopback with hosts monitored"
	/root/nfst statd 127.0.0.1 mon nbself; /root/nfst statd 127.0.0.1 mon exthost
	/root/nfst statd 127.0.0.1 unmonall nbself; sleep 1
	pgrep -x rpc.statd >/dev/null && echo "statd still running" || echo "statd GONE"
	/root/nfst statd 127.0.0.1 stat nbself
	say "kernel after all of it"
	uptime; dmesg | grep -iE 'panic|assert|blkfree|ufs_inactive' || echo "no panic, assert or ffs complaint in dmesg"
	tail -30 /var/log/lockdbg.log | sed 's/^[A-Z][a-z]* *[0-9]* //' | grep -iE 'refused|ignored' | sort | uniq -c
	;;
ext-prep)
	rpcinfo -p | grep -E '100024|100021|100000|100005|100003'
	;;
esac
