#!/bin/sh
# On the runner: the Linux kernel of the work as a client of the NetBSD
# server, in virtme-ng guests (exid-linux-new.sh), with what the server
# has read between them by the tree's getfacl.  After ownerrights-linux.sh,
# which put nfs4-acl-tools on the runner.  exid-linux-new-host.sh OUT
OUT=$1
REL=https://github.com/zakinko/linux/releases/download/acl-ownerrights-exid1-kernel/acl-ownerrights-exid1-kernel.tar.gz
F=lnew$$
W=$(mktemp -d)
{
	sudo apt-get install -y -q qemu-system-x86 >/dev/null 2>&1
	sudo pip3 install --break-system-packages -q virtme-ng >/dev/null 2>&1
	sudo chmod 666 /dev/kvm || :
	curl -sSfL "$REL" | tar -C "$W" -xzf - || { echo "FAIL: no kernel"; exit 1; }
	echo "kernel of $(cat $W/COMMIT 2>/dev/null)"
	ssh netbsd "echo a > /tank/x/$F; /var/tmp/aclu/setfacl -m owner_rights@:c::allow,u:2003:r::allow /tank/x/$F; sysctl -w vfs.nfsv4.exchid_extwho=2048"
	g() { echo "SERVER $1: owner_rights@ lines $(ssh netbsd "/var/tmp/aclu/getfacl -q /tank/x/$F" | grep -c owner_rights@)"; }
	v() { timeout 300 vng --run "$W/bzImage" --user root --cpus 2 --memory 2G \
	    --qemu-opts="-netdev user,id=n0 -device virtio-net-pci,netdev=n0" \
	    --exec "sh $PWD/ci/nfsv4/exid-linux-new.sh $1 $F" 2>&1 | grep -E '^(client|mount|COUNT|RC|  )'; }
	echo "=== the server knows the bit (vfs.nfsv4.exchid_extwho=2048)"
	v new; g "after the new client took it out (want 0)"
	v add; g "after the new client put it back (want 1)"
	echo "=== the server does not know it (0)"
	ssh netbsd 'sysctl -w vfs.nfsv4.exchid_extwho=0'
	v old; g "after the client written back and given it (want 1)"
} 2>&1 | tee "$OUT/ownerrights-exid-linux-new.txt"
rm -rf "$W"
