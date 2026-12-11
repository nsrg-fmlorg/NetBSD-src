#!/bin/sh
# In the FreeBSD 15.1 VM booted on the kernel of the work (zakinko/
# freebsd-src release ownerrights-exid1-kernel), whose client sets the flag
# of vfs.nfs.exchid_extwho at EXCHANGE_ID and sends it again without it on
# NFS4ERR_INVAL.  127.0.0.1:2049 is the NetBSD server; the runner reads its
# ACL between the phases.  exid-freebsd-new.sh PHASE FILE
#   new   the server knows the bit: OWNER_RIGHTS@ shown, taken out
#   add   put back
#   old   the server does not know it: shown none, written back, refused
P=$1; F=$2; m=/mnt
export LD_LIBRARY_PATH=/var/tmp/or/lib
G=/var/tmp/or/bin/getfacl; S=/var/tmp/or/bin/setfacl
sysctl vfs.nfs.exchid_extwho=2048
echo "client $(uname -v | cut -c1-60)"
mount -t nfs -o nfsv4,minorversion=1,port=2049,tcp 127.0.0.1:/tank/x $m; echo "mount rc=$?"
n() { $G -q $m/$F 2>/dev/null | grep -c owner_rights@; }
case $P in
new)
	$G -q $m/$F | sed 's/^/  /'
	echo "COUNT OWNER_RIGHTS@ shown: $(n)"
	$S -x owner_rights@:c::allow $m/$F; echo "RC taken out: $?";;
add)
	$S -m owner_rights@:c::allow $m/$F; echo "RC put back: $?"
	echo "COUNT OWNER_RIGHTS@ shown: $(n)";;
old)
	echo "COUNT OWNER_RIGHTS@ shown: $(n)"
	$G -q $m/$F > /var/tmp/exid.acl; $S -b -M /var/tmp/exid.acl $m/$F; echo "RC written back: $?"
	$S -m owner_rights@:c::allow $m/$F; echo "RC given: $?";;
esac
umount $m
