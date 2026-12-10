#!/bin/sh
# In the VM, after in-vm.sh: NFSv3 from nfsd(8) (sys/nfs), which is the
# server of version 2 and 3 here; port 2049 over TCP is the version 4
# server's, so nfsd(8) takes UDP and nfs3tcp hands it TCP on port 2050,
# as pnfs-ff.sh does.  mountd on a fixed port (4046) the runner maps,
# without reserved ports.  Then the members and the areas in tank/x.
export LD_LIBRARY_PATH=/lib
export PATH=/var/tmp/aclu:$PATH
D=/var/tmp/nfsv4
pgrep -x nfsd >/dev/null || /usr/sbin/nfsd -u -n 4
cd $D && { pgrep -x nfs3tcp >/dev/null || nohup ./nfs3tcp 2050 </dev/null >nfs3tcp.log 2>&1 & }
pkill -x mountd; sleep 1
/usr/sbin/mountd -N -p 4046
sleep 2
# Windows asks rpcbind and speaks TCP only through the runner's relay
# (relay.sh), whose port 2049 goes to nfs3tcp's 2050.
cc -o $D/v3/regtcp $D/v3/regtcp.c && $D/v3/regtcp 2049
rpcinfo -p 127.0.0.1
showmount -e 127.0.0.1
netstat -an -f inet | grep -E '\.(111|2049|2050|4046) '
sh $D/v3/users-nb.sh
GRP='g:proj:rwxpDdaARWcs:fd:allow'
ORI='owner_rights@:c:fd:allow'
which setfacl getfacl
zfs get -H -o name,property,value aclmode,aclinherit tank/x
sysctl vfs.zfs 2>/dev/null | grep -E 'acl_(mode|trivial|delete)_old'
for L; do
	for d in /tank/x/v3or-$L /tank/x/v3st-$L; do
		rm -rf $d; mkdir $d; chown root:proj $d; chmod 770 $d
		case $d in *v3or-*) a="$ORI,$GRP" ;; *) a="$GRP" ;; esac
		setfacl -m "$a" $d; echo "$d setfacl rc=$?"
		getfacl -q $d | sed 's/^/    /'
	done
done
