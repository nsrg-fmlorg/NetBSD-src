#!/bin/sh
# The Linux client of the runner and nfs4-acl-tools as they come, against
# a server that leaves OWNER_RIGHTS@ out of the acl and the dacl
# (vfs.generic.acl_nfs4_extwho=0) for clients that do not set the flag of
# vfs.nfsv4.exchid_extwho at EXCHANGE_ID, as this one does not.  They copy the ACL through as text, so they would not harm the
# ACE if they saw it; here they do not see it, and whatever root does
# with them must leave it where it was.  What the server has is read
# there, by the tree's getfacl.  After ownerrights-linux.sh, which made
# the users.  Last, the same client on an export of -extwho=new, where it
# is told the who all the same.  ownerrights-exid-linux.sh OUT
OUT=$1
VERS=${VERS:-4.1}
m=/mnt/or
A=/tank/x/lx$$
G=/var/tmp/aclu/getfacl
W=$(mktemp -d)
srv() { ssh netbsd "$@"; }
truth() { srv "$G -q $A/$1"; }
tags() { truth "$1" | awk -F: '{ sub(/^ +/, "", $1); printf "%s%s ", $1, ($1 == "user" || $1 == "group") ? ":" $2 : "" } END { print "" }'; }
same() { truth "$2" >$W/after; if cmp -s $W/before $W/after; then echo "  $1: the ACL on the server is as it was";
	else echo "  $1: the ACL on the server CHANGED"; diff $W/before $W/after | sed 's/^/    /'; fi; }
run() { o=$("$@" 2>&1 </dev/null); r=$?; echo "  rc=$r $*" | cut -c1-120
	[ -z "$o" ] || echo "$o" | head -4 | sed 's/^/    out: /' | cut -c1-150; }
mnt() { sudo mount -t nfs -o vers=$VERS,proto=tcp,port=2049,addr=127.0.0.1,clientaddr=127.0.0.1,sec=sys,hard,timeo=100,retrans=2 \
	    127.0.0.1:/tank/x $m; }
{
	uname -r; dpkg -s nfs4-acl-tools | grep '^Version'
	srv 'sysctl -w vfs.nfsv4.exchid_extwho=2048; sysctl vfs.generic.acl_nfs4_extwho'
	srv "mkdir $A; chown root:proj $A; chmod 770 $A
	    /var/tmp/aclu/setfacl -m owner_rights@:c:fd:allow,g:proj:rwxpDdaARWcs:fd:allow $A; $G -q $A"
	mnt; echo "  mount rc=$?"; sudo ls -ld $m/lx$$ | sed 's/^/    /'
	f=$m/lx$$/f
	sudo -u m1 sh -c "umask 022; echo a > $f"
	echo "--- the file a member made: the server's ACL, and what nfs4_getfacl shows"
	truth f | sed 's/^/    server: /'
	sudo nfs4_getfacl $f | sed 's/^/    client: /'
	echo "  OWNER_RIGHTS@ in what the client shows: $(sudo nfs4_getfacl $f | grep -c OWNER_RIGHTS@)"
	echo "--- root: nfs4_getfacl | nfs4_setfacl -S (the acl carries no ACE4_INHERITED_ACE, RFC 8881 s6.2.1.4.1)"
	truth f >$W/before
	sudo nfs4_getfacl $f >$W/acl.txt; run sudo nfs4_setfacl -S $W/acl.txt $f; same "written back" f
	echo "  $(tags f)"
	echo "--- root: the raw xattr written back"
	truth f >$W/before
	v=$(sudo getfattr --only-values -e hex -n system.nfs4_acl $f 2>/dev/null | tail -1)
	run sudo setfattr -n system.nfs4_acl -v "$v" $f; same "xattr written back" f
	echo "--- root: an ACE added, one removed, the ACL replaced by three ACEs"
	run sudo nfs4_setfacl -a A::2003:r $f; echo "  $(tags f)"
	run sudo nfs4_setfacl -x A::2003:r $f; same "added and removed" f
	run sudo nfs4_setfacl -s A::OWNER@:rwatTnNcCy,A::GROUP@:rtncy,A::EVERYONE@:rtncy $f; echo "  $(tags f)"
	echo "--- root writes OWNER_RIGHTS@ through the acl: refused"
	truth f >$W/before
	run sudo nfs4_setfacl -a A::OWNER_RIGHTS@:c $f; same "OWNER_RIGHTS@ by the acl" f
	echo "--- the dacl, where the tools have it"
	for c in "nfs4_getfacl --dacl $f" "nfs4_getdacl $f"; do run sudo $c; done
	sudo getfattr --only-values -e hex -n system.nfs4_dacl $f >$W/dacl.hex 2>$W/dacl.err
	echo "  getfattr system.nfs4_dacl rc=$? $(cut -c1-60 $W/dacl.err) bytes $(($(wc -c <$W/dacl.hex) / 2))"
	if [ -s $W/dacl.hex ]; then
		truth f >$W/before
		run sudo setfattr -n system.nfs4_dacl -v "$(tail -1 $W/dacl.hex)" $f; same "the dacl xattr written back" f
	fi
	echo "--- the owner, a member"
	sudo rm -f $f; sudo -u m1 sh -c "umask 022; echo a > $f"; truth f >$W/before
	run sudo -u m1 chmod 600 $f
	run sudo -u m1 nfs4_setfacl -a A::2003:r $f
	run sudo -u m1 nfs4_setfacl -s A::OWNER@:rwatTnNcCy,A::GROUP@:rtncy,A::EVERYONE@:rtncy $f
	same "the member's attempts" f
	run sudo chmod 660 $f; echo "  after root's chmod: $(tags f)"
	sudo umount $m
	echo "--- the same client on /tank/xn, exported -extwho=new"
	srv "LD_LIBRARY_PATH=/lib zfs list tank/xn >/dev/null 2>&1 || LD_LIBRARY_PATH=/lib zfs create -o aclmode=passthrough -o aclinherit=passthrough tank/xn
	    chmod 1777 /tank/xn; echo a > /tank/xn/f$$; /var/tmp/aclu/setfacl -m owner_rights@:c::allow,u:2003:r::allow /tank/xn/f$$
	    cp /etc/exports /etc/exports.lx; echo '/tank/xn -maproot=root -noresvport -extwho=new' >> /etc/exports
	    kill -HUP \$(cat /var/run/mountd.pid); sleep 2"
	sudo mount -t nfs -o vers=$VERS,proto=tcp,port=2049,addr=127.0.0.1,clientaddr=127.0.0.1,sec=sys,hard,timeo=100,retrans=2 \
	    127.0.0.1:/tank/xn $m; echo "  mount rc=$?"
	sudo nfs4_getfacl $m/f$$ | sed 's/^/    client: /'
	echo "  OWNER_RIGHTS@ in what the client shows: $(sudo nfs4_getfacl $m/f$$ | grep -c OWNER_RIGHTS@)"
	run sudo nfs4_setfacl -x A::OWNER_RIGHTS@:c $m/f$$
	echo "  OWNER_RIGHTS@ on the server after it was taken out: $(srv "/var/tmp/aclu/getfacl -q /tank/xn/f$$" | grep -c owner_rights@)"
	run sudo nfs4_setfacl -a A::OWNER_RIGHTS@:c $m/f$$
	echo "  OWNER_RIGHTS@ on the server after it was put back: $(srv "/var/tmp/aclu/getfacl -q /tank/xn/f$$" | grep -c owner_rights@)"
	sudo umount $m
	srv 'mv /etc/exports.lx /etc/exports; kill -HUP $(cat /var/run/mountd.pid); sysctl -w vfs.nfsv4.exchid_extwho=0'
} 2>&1 | tee "$OUT/ownerrights-exid-linux-$VERS.txt"
rm -rf "$W"
