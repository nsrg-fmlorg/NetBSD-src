#!/bin/sh
# On the runner: the FreeBSD 15.1 VM moved to the kernel of the work and
# its client against the NetBSD server (exid-freebsd-new.sh), with what
# the server has read between the phases.  exid-freebsd-new-host.sh OUT
OUT=$1
REL=https://github.com/zakinko/freebsd-src/releases/download/ownerrights-exid1-kernel/built.tar.zst
F=fnew$$
{
	curl -sSfL -o built.tar.zst "$REL" || { echo "FAIL: no kernel"; exit 1; }
	scp -q built.tar.zst ci/nfsv4/exid-freebsd-new.sh freebsd:/var/tmp/
	ssh freebsd 'tar -C / -xf /var/tmp/built.tar.zst && nextboot -k kernel.or && (shutdown -r now >/dev/null 2>&1 &)'
	sleep 60
	i=0; until ssh -o ConnectTimeout=5 freebsd true 2>/dev/null || [ $i -ge 40 ]; do sleep 10; i=$((i + 1)); done
	ssh freebsd 'uname -a; kldstat | grep -c zfs; sysctl vfs.nfs.exchid_extwho'
	ssh -f -N -o ExitOnForwardFailure=yes -R 2049:127.0.0.1:2049 freebsd
	sleep 2
	ssh netbsd "echo a > /tank/x/$F; /var/tmp/aclu/setfacl -m owner_rights@:c::allow,u:2003:r::allow /tank/x/$F; sysctl -w vfs.nfsv4.exchid_extwho=2048"
	g() { echo "SERVER $1: owner_rights@ lines $(ssh netbsd "/var/tmp/aclu/getfacl -q /tank/x/$F" | grep -c owner_rights@)"; }
	echo "=== the server knows the bit (vfs.nfsv4.exchid_extwho=2048)"
	ssh freebsd "sh /var/tmp/exid-freebsd-new.sh new $F"; g "after the new client took it out (want 0)"
	ssh freebsd "sh /var/tmp/exid-freebsd-new.sh add $F"; g "after the new client put it back (want 1)"
	echo "=== the server does not know it (0)"
	ssh netbsd 'sysctl -w vfs.nfsv4.exchid_extwho=0'
	ssh freebsd "sh /var/tmp/exid-freebsd-new.sh old $F"; g "after the client written back and given it (want 1)"
} 2>&1 | tee "$OUT/ownerrights-exid-freebsd-new.txt"
