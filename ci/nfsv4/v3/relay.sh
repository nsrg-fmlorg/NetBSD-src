#!/bin/sh
# relay.sh ADDR [NFSPORT]: give the runner a further address, ADDR, and relay its
# rpcbind, NFS and mountd ports (TCP and UDP) to the VM's mappings on
# 127.0.0.1.  Windows reached the mappings anyvm makes on the docker
# bridge for rpcbind and showmount, but its mounts failed there
# (Network Error 53: mountd saw the docker bridge mapping's requests as
# coming from elsewhere and refused them), while a relay to 127.0.0.1
# served it.  UDP through QEMU's user network got no answer either way,
# so Windows has to use TCP; it still sends NFS NULL over UDP before it
# mounts and does not mount without an answer, so UDP goes to the same
# port.  NFSPORT is the runner's port the NFS port of ADDR goes to over
# TCP (2049 if not given).
A=$1; N=${2:-2049}
sudo apt-get install -y -q socat >/dev/null 2>&1
sudo ip addr add $A/32 dev lo
for p in 111 2049 4046; do
	t=$p; [ $p = 2049 ] && t=$N
	sudo nohup socat TCP4-LISTEN:$p,bind=$A,fork,reuseaddr TCP4:127.0.0.1:$t >/dev/null 2>&1 &
	sudo nohup socat UDP4-RECVFROM:$p,bind=$A,fork UDP4-SENDTO:127.0.0.1:$p >/dev/null 2>&1 &
done
sleep 1
sudo ss -lntup | grep "$A"
echo "--- from the runner, through the relay and straight"
for a in $A 127.0.0.1 172.17.0.1; do
	for t in -t -u; do echo "$a $t: $(timeout 10 rpcinfo $t $a 100005 3 2>&1 | head -1)"; done
done
