#!/bin/sh
# OWNER_RIGHTS@ (draft-ietf-nfsv4-acls-update-06 8.4.3) in a group area on
# ZFS, from the Linux client of the runner.  The ACL is set from here with
# nfs4_setfacl, so the who string goes through the server both ways.  For
# each action as a member: rc, the ACL, the content, and whether the other
# member can still read and write.  ownerrights-linux.sh OUT [TAG]
#
# With SRVACL set, for a server whose acl attribute does not carry
# OWNER_RIGHTS@ (vfs.generic.acl_nfs4_extwho=0): the ACE is put on the
# area on the server, and counted there, by the tree's setfacl and
# getfacl; everything else is as without.  PFX names the areas apart.
#
# The workflow runs this three times: for 4.1, for 4.0, and for 4.0 again
# as "inherit" after the tests of exclusive creates.  Those are the
# control for ACL_TYPE_NFS4X and the xdacl, so the first sets the server
# as it was before them: the acl carries OWNER_RIGHTS@, and a create's ACL
# is set as RFC 8881 s6.4.3 has it.  The second goes on to
# ownerrights-xdacl.sh, in a step with no time limit of its own.  The
# third leaves the server with its switches as they come and the xdacl
# served, for the FreeBSD client that the workflow runs next, and
# ownerrights-truth.sh running for it.
OUT=$1
VERS=${VERS:-4.1}
[ -n "${2:-}" ] || ssh netbsd 'sysctl -w vfs.generic.acl_nfs4_extwho=1; sysctl -w vfs.nfsv4.create_acl_asgiven=1; sysctl -w vfs.nfsv4.xdacl=0'
LOG=$OUT/ownerrights-linux-$VERS${2:+-$2}.txt
sudo apt-get install -y -q nfs-common nfs4-acl-tools attr rsync vim-tiny >/dev/null 2>&1
sudo modprobe nfs || {
	sudo apt-get install -y -q "linux-modules-extra-$(uname -r)" >/dev/null 2>&1
	sudo modprobe nfs
}
sudo modprobe nfsv4
echo 40100 | sudo tee /sys/module/nfs/parameters/callback_tcpport >/dev/null
echo Y | sudo tee /sys/module/nfs/parameters/nfs4_disable_idmapping >/dev/null
# The same numbers on both sides, as AUTH_SYS carries numbers.
sudo groupadd -g 3000 proj; sudo groupadd -g 3001 solo
sudo useradd -u 2001 -g 100 -G proj,solo -m m1
sudo useradd -u 2002 -g 100 -G proj -m m2
sudo useradd -u 2003 -g 100 -m out
ssh netbsd 'groupadd -g 3000 proj; groupadd -g 3001 solo
    useradd -u 2001 -g 100 -G proj,solo m1; useradd -u 2002 -g 100 -G proj m2
    useradd -u 2003 -g 100 out; id m1'
m=/mnt/or
sudo mkdir -p $m
# Every operation on the mount under a limit, with the time: the mount is
# hard, and a server that does not answer would otherwise hold the step
# until its own limit with nothing in the log.  On a timeout, what the
# server's processes are waiting on.
TMO=${TMO:-60}
srvwait() {
	tail -c 3000 $(find /home/runner /tmp -name '*.serial.log' 2>/dev/null | head -1) 2>/dev/null |
	    tr -d '\r' | tail -15 | sed 's/^/    console: /'
	ssh -o ConnectTimeout=10 netbsd 'ps -axo pid,lid,wchan,stat,time,command | grep -E "nfsd|zfs|  PID" | grep -v grep | head -40' 2>&1 |
	    sed 's/^/    server: /'
}
# Its own status variable: state() and as() use r.  A process that waits
# on a hard mount may not die even to SIGKILL, so it is waited for in the
# background and left behind past the limit.
tmo() {
	timeout -s KILL $TMO "$@" &
	_p=$!
	_t=0
	while kill -0 $_p 2>/dev/null && [ $_t -lt $((TMO + 5)) ]; do
		sleep 1; _t=$((_t + 1))
	done
	if kill -0 $_p 2>/dev/null; then
		echo "  TIMEOUT ${TMO}s at $(date +%T), left behind: $*" | cut -c1-160
		srvwait
		return 124
	fi
	wait $_p; _r=$?
	[ $_r -ne 124 ] && [ $_r -ne 137 ] || { echo "  TIMEOUT ${TMO}s at $(date +%T): $*" | cut -c1-160; srvwait; }
	return $_r
}
GRP='rwaDdxtTnNcy'	# members: everything but write_acl (C) and write_owner (o)
nproj() { tmo sudo nfs4_getfacl "$1" 2>/dev/null | grep -c ':3000:'; }
nori() {
	if [ -n "${SRVACL:-}" ]; then
		ssh netbsd "/var/tmp/aclu/getfacl -q '/tank/x${1#$m}'" 2>/dev/null |
		    grep -c 'owner_rights@'
	else
		tmo sudo nfs4_getfacl "$1" 2>/dev/null | grep -c 'OWNER_RIGHTS@'
	fi
}
as() { t0=$(date +%s); o=$(tmo sudo -u "$1" sh -c "$2" 2>&1 </dev/null); r=$?
	echo "  rc=$r $1: $2 [$(date +%T) $(($(date +%s) - t0))s]" | cut -c1-140
	[ -z "$o" ] || echo "$o" | head -4 | sed 's/^/    out: /' | cut -c1-150; }
state() {
	tmo sudo stat -c '  mode %A owner %U:%G' "$1"
	for v in m1 m2 out; do
		tmo sudo -u $v cat "$1" >/dev/null 2>&1 && r=r || r=-
		tmo sudo -u $v sh -c ": >> '$1'" >/dev/null 2>&1 && w=w || w=-
		printf '  %s:%s%s' $v $r $w
	done
	echo "   named-proj=$(nproj "$1") owner_rights=$(nori "$1")"
	echo "  content: $(tmo sudo cat "$1" | tr '\n' '|' | cut -c1-40)"
}
fresh() { tmo sudo rm -f "$1"; tmo sudo -u m1 sh -c "umask 022; echo a > '$1'"; }
try() { d=$1; u=$2; shift 2; f=$d/f; fresh $f; as $u "$*"; state $f; }
area() { # dir label extra-aces
	d=$1; echo; echo "##### $2 ($d)"
	sudo mkdir -p $d; sudo chown 0:3000 $d; sudo chmod 770 $d
	if [ -n "${SRVACL:-}" ] && [ -n "$3" ]; then
		sudo nfs4_setfacl -s "A::OWNER@:rwaDdxtTnNcCoy,A:fdg:3000:$GRP" $d
		echo "  nfs4_setfacl rc=$?"
		ssh netbsd "/var/tmp/aclu/setfacl -a 2 owner_rights@:c:fd:allow /tank/x/$(basename $d)"
		echo "  setfacl on the server rc=$?"
		ssh netbsd "/var/tmp/aclu/getfacl -q /tank/x/$(basename $d)" | sed 's/^/    server: /'
	else
		sudo nfs4_setfacl -s "A::OWNER@:rwaDdxtTnNcCoy,A:fdg:3000:$GRP$3" $d
		echo "  nfs4_setfacl rc=$?"
	fi
	sudo nfs4_getfacl $d | sed 's/^/    /'
	ssh netbsd "ls -ld /tank/x/$(basename $d)"
	printf 'xx\n' > /tmp/src; chmod 644 /tmp/src; touch -d 2026-01-01 /tmp/src
	(cd /tmp; rm -rf tt; mkdir tt; cp -p src tt/f; tar cf t.tar -C tt f)
	echo "--- f as created by m1"; fresh $d/f; sudo nfs4_getfacl $d/f | sed 's/^/    /'; state $d/f
	f=$d/f
	try $d m1 "chmod 600 $f"
	try $d m1 "chmod 666 $f"
	try $d m1 "chmod 777 $f"
	try $d m2 "chmod 666 $f"
	try $d m1 "nfs4_setfacl -a A::2003:rw $f"
	try $d m1 "chgrp solo $f"
	try $d m1 "sh -c 'echo 1 >> $f'"
	try $d m1 "cp /tmp/src $f"
	try $d m1 "cp -p /tmp/src $f"
	try $d m1 "install -m 640 /tmp/src $f"
	try $d m1 "tar -xpf /tmp/t.tar -C $d"
	try $d m1 "rsync -a /tmp/src $f"
	try $d m1 "vi -u NONE -es -c 'normal Ax' -c wq $f"
	try $d m1 "sed -i s/a/b/ $f"
	try $d m1 "sh -c 'echo new > $d/t && mv $d/t $f'"
	echo "--- inheritance"
	sudo rm -rf $d/n $d/sub
	as m1 "umask 022; echo n > $d/n; mkdir $d/sub"
	as m2 "umask 022; echo s > $d/sub/s"
	for x in $d/n $d/sub $d/sub/s; do echo "  $x"; sudo nfs4_getfacl $x | sed 's/^/    /'; state $x; done
	echo "--- a client that copies the ACL back as text (root, nfs4_getfacl | nfs4_setfacl -S)"
	fresh $f; sudo nfs4_getfacl $f > /tmp/acl.txt; sudo nfs4_setfacl -S /tmp/acl.txt $f; echo "  rc=$?"
	sudo nfs4_getfacl $f | sed 's/^/    /'; state $f
	echo "--- the raw xattr written back (root, getfattr/setfattr system.nfs4_acl)"
	fresh $f; v=$(sudo getfattr --only-values -e hex -n system.nfs4_acl $f 2>/dev/null | tail -1)
	sudo setfattr -n system.nfs4_acl -v "$v" $f; echo "  rc=$?"; state $f
	echo "--- root repairs"
	fresh $f; as m1 "chmod 600 $f"; sudo chmod 660 $f; echo "  root chmod 660 rc=$?"
	sudo nfs4_getfacl $f | sed 's/^/    /'; state $f
}
{
	uname -a
	sudo mount -v -t nfs -o vers=$VERS,proto=tcp,port=2049,addr=127.0.0.1,clientaddr=127.0.0.1,sec=sys,hard,timeo=100,retrans=2 \
	    127.0.0.1:/tank/x $m || exit 1
	ssh netbsd 'LD_LIBRARY_PATH=/lib zpool get -H feature@acl_owner_rights tank'
	area $m/${PFX:-}or 'OWNER_RIGHTS@ read_acl only' ',A:fd:OWNER_RIGHTS@:c'
	area $m/${PFX:-}stock 'no OWNER_RIGHTS@' ''
	ssh netbsd 'LD_LIBRARY_PATH=/lib zpool get -H feature@acl_owner_rights tank'
	sudo umount $m
} 2>&1 | tee "$LOG"
if [ -z "${2:-}" ] && [ "$VERS" = 4.0 ]; then
	sh ci/nfsv4/ownerrights-xdacl.sh "$OUT"
elif [ "${2:-}" = inherit ]; then
	ssh netbsd 'sysctl -w vfs.generic.acl_nfs4_extwho=0; sysctl -w vfs.nfsv4.create_acl_asgiven=0; sysctl -w vfs.nfsv4.xdacl=1
	    nohup sh /var/tmp/nfsv4/ownerrights-truth.sh /tank/x/or </dev/null >/dev/null 2>&1 &'
fi
