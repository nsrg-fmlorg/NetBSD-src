#!/bin/sh
# in the guest: the local side.  Locks on the NFS mount, where rpcbind sends a
# loopback caller, an NLM lock taken and dropped, and a restart notification.
PATH=/sbin:/usr/sbin:/bin:/usr/bin:/root; export PATH
NB=$(awk '/ nbself$/ {print $1}' /etc/hosts)
say() { echo; echo "== $*"; }
st() { echo "  server file $1: $(lk $1 flocktry)"; }
L=/var/log/lockdbg.log
mark() { wc -l <$L | tr -d ' '; }
since() { sed -n "$(( $1 + 1 )),\$p" $L | sed 's/^[A-Z][a-z]* *[0-9]* //'; }

say "fcntl and flock on the NFSv3 mounts (the NetBSD client keeps these to itself: nfs_advlock is lf_advlock)"
m=$(mark)
for d in /mnt/t /mnt/f; do
	lk $d/lockfile hold 4 & sleep 1
	lk $d/lockfile test; lk $d/lockfile try
	wait; lk $d/lockfile test; lk $d/lockfile try
	lk $d/lockfile2 flock 1
done
echo "daemon log lines during this: $(since $m | wc -l | tr -d ' ')"

say "where rpcbind sends a caller on the loopback address"
for p in 100024 100021; do
	nfst getport 127.0.0.1 udp $p 1; nfst getport 127.0.0.1 tcp $p 1
	nfst getaddr 127.0.0.1 udp $p 1; nfst getaddr 127.0.0.1 tcp $p 1
	nfst getaddr ::1 udp6 $p 1; nfst getaddr ::1 tcp6 $p 1
done
nfst getaddr $NB udp 100024 1
echo "localhost resolves to: $(getent hosts localhost | tr '\n' ' ')"

say "wait out lockd's grace period"
t0=$(cat /root/lockd.started); while [ $(( $(date +%s) - t0 )) -lt 40 ]; do sleep 2; done; echo "waited"

for e in /export /exportf; do
say "NLM4 lock on $e/f as nbself.100 (to lockd on 127.0.0.1): lockd must get statd to monitor nbself"
m=$(mark)
nfst statd 127.0.0.1 stat nbself
st $e/f
nfst nlm 127.0.0.1 $e f lock nbself 100 1
st $e/f
nfst nlm 127.0.0.1 $e f test nbself 200
nfst nlm 127.0.0.1 $e f lock nbself 200 1
nfst nlm 127.0.0.1 $e f unlock nbself 100
st $e/f
sleep 1; since $m
done

say "v1 over udp as well"
m=$(mark)
NFST_NLMV1=1 NFST_PROTO=udp nfst nlm 127.0.0.1 /export f lock nbself 101 1; st /export/f
NFST_NLMV1=1 NFST_PROTO=udp nfst nlm 127.0.0.1 /export f unlock nbself 101; st /export/f
sleep 1; since $m

say "a client restart: lock as nbself ($NB), then SM_NOTIFY naming nbself with a new state"
m=$(mark)
nfst nlm 127.0.0.1 /export f lock nbself 100 1; st /export/f
NFST_PROTO=udp nfst statd 127.0.0.1 notify nbself 3; sleep 3
echo "after SM_NOTIFY from 127.0.0.1 (not an address of nbself; want: still locked):"; st /export/f
NFST_PROTO=udp nfst statd $NB notify nbself 3; sleep 5
echo "after SM_NOTIFY from $NB (its address; want: released):"; st /export/f
sleep 1; since $m

say "refusals and failures in the log so far (want none but the one notification above)"
grep -n -E 'refused|failed|Failed|ignored|Invalid|denied' $L | sed 's/^\([0-9]*\):[A-Z][a-z]* *[0-9]* /\1: /'
