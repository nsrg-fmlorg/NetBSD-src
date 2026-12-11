#!/bin/sh
# In a virtme-ng guest of the Linux kernel of the work (zakinko/linux
# release acl-ownerrights-exid1-kernel), which sets the flag of
# nfs.exchid_extwho at EXCHANGE_ID and sends it again without it when the
# server answers NFS4ERR_INVAL.  The NetBSD server is the runner's
# 127.0.0.1:2049, 10.0.2.2 from here.  The runner reads the server's ACL
# between the runs.  exid-linux-new.sh PHASE FILE
#   new   the server knows the bit: OWNER_RIGHTS@ shown, taken out, and
#         4.0 on the same file shows none
#   add   OWNER_RIGHTS@ put back through the acl
#   old   the server does not know the bit: shown none, written back as
#         read, refused when given
P=$1; F=$2; m=/run/exid; A=/run/exid.acl
mkdir -p $m
# The guest's network is not set up by virtme-ng: slirp's, by hand.
dev=$(ls /sys/class/net | grep -v '^lo$' | head -1)
ip link set lo up; ip link set $dev up
ip addr add 10.0.2.15/24 dev $dev; ip route add default via 10.0.2.2
echo 2048 > /sys/module/nfs/parameters/exchid_extwho
echo "client $(uname -r), nfs.exchid_extwho=$(cat /sys/module/nfs/parameters/exchid_extwho)"
mnt() { mount -t nfs -o vers=$1,proto=tcp,port=2049,sec=sys 10.0.2.2:/tank/x $m; echo "mount $1 rc=$?"; }
n() { nfs4_getfacl $m/$F | grep -c OWNER_RIGHTS@; }
case $P in
new)
	mnt 4.1
	nfs4_getfacl $m/$F | sed 's/^/  /'
	echo "COUNT 4.1 OWNER_RIGHTS@ shown: $(n)"
	nfs4_setfacl -x A::OWNER_RIGHTS@:c $m/$F; echo "RC taken out: $?"
	umount $m
	mnt 4.0
	echo "COUNT 4.0 OWNER_RIGHTS@ shown: $(n)"
	umount $m;;
add)
	mnt 4.1
	nfs4_setfacl -a A::OWNER_RIGHTS@:c $m/$F; echo "RC put back: $?"
	echo "COUNT 4.1 OWNER_RIGHTS@ shown: $(n)"
	umount $m;;
old)
	mnt 4.1
	echo "COUNT 4.1 OWNER_RIGHTS@ shown: $(n)"
	nfs4_getfacl $m/$F > $A; nfs4_setfacl -S $A $m/$F; echo "RC written back: $?"
	nfs4_setfacl -a A::OWNER_RIGHTS@:c $m/$F; echo "RC given: $?"
	umount $m;;
esac
