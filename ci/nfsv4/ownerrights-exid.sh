#!/bin/sh
# On the runner, from ownerrights-linux.sh, between the measurements of
# OWNER_RIGHTS@ that were there before ACL_TYPE_NFS4X and the EXCHANGE_ID
# flag, which run with the server set as it was then (the control): the
# same server with its switches as they come, where the acl and the dacl
# leave OWNER_RIGHTS@ out and keep it but for a client that sets the flag
# (EXCHGID4_FLAG_SUPP_EXT_WHO).  By pynfs, on the server itself, and from
# the Linux client of the runner, which does not set it.  The server is
# set back for the control at the end.
#   ownerrights-exid.sh OUT
OUT=$1
C=ci/nfsv4
V=/var/tmp/nfsv4
# acl-user.sh was given no number by the workflow; it must be the tree's.
PCX=$(awk '$2 == "_PC_ACL_NFS4X" { print $3 }' sys/sys/unistd.h)
echo "_PC_ACL_NFS4X is $PCX"
tar -cf - sys/sys/acl.h $C/aclraw.c | ssh netbsd 'tar -C /var/tmp/aclsrc -xf -'
scp $C/acl-user.sh $C/ownerrights-xdacl-local.sh $C/ownerrights-truth.sh netbsd:$V/
ssh netbsd "sh $V/acl-user.sh /var/tmp/aclsrc $PCX"

ssh netbsd 'sysctl -w vfs.generic.acl_nfs4_extwho=0; sysctl -w vfs.nfsv4.create_acl_asgiven=0'
cp $C/exid.py "$HOME/pynfs/nfs4.1/"
cp $C/exid40.py "$HOME/pynfs/nfs4.0/"
(cd "$HOME/pynfs/nfs4.1" && timeout 1200 python3 ./exid.py /tank/x) 2>&1 |
    tee "$OUT/ownerrights-exid.txt"
# The bit is the server's to set: the same at another.
(cd "$HOME/pynfs/nfs4.1" && timeout 1200 python3 ./exid.py /tank/x 0x1000) \
    >"$OUT/ownerrights-exid-1000.txt" 2>&1
grep -E '^(FAILED|unexpected)' "$OUT/ownerrights-exid-1000.txt"
(cd "$HOME/pynfs/nfs4.0" && timeout 120 python3 ./exid40.py /tank/x) 2>&1 |
    tee "$OUT/ownerrights-exid40.txt"

ssh netbsd "sh $V/ownerrights-xdacl-local.sh" 2>&1 |
    tee "$OUT/ownerrights-xdacl-local.txt"

VERS=4.1 sh $C/ownerrights-exid-linux.sh "$OUT"
VERS=4.0 sh $C/ownerrights-exid-linux.sh "$OUT"
SRVACL=1 PFX=x sh $C/ownerrights-linux.sh "$OUT" xd
ssh netbsd 'sysctl -w vfs.nfsv4.excl_inherit=1'
VERS=4.0 SRVACL=1 PFX=y sh $C/ownerrights-linux.sh "$OUT" xd
ssh netbsd 'sysctl -w vfs.nfsv4.excl_inherit=0'
ssh netbsd 'sysctl -w vfs.generic.acl_nfs4_extwho=1; sysctl -w vfs.nfsv4.create_acl_asgiven=1'
