#!/bin/sh
# On the runner: the other host for the NetBSD guest.  Calls come in through
# qemu's user network, so the guest sees 10.0.2.2.  Patched kernel and daemons only.
set -u
H=$(cd $(dirname $0) && pwd); T=$H/nfst-linux; W=$RUNNER_TEMP
cc -O -w -I/usr/include/tirpc -o $T $H/nfst.c -ltirpc || exit 1
g() { ssh netbsd "PATH=/sbin:/usr/sbin:/bin:/usr/bin:/root; $*"; }
say() { echo; echo "== $*"; }
L=/var/log/lockdbg.log
mark() { g "wc -l <$L" | tr -d ' '; }
since() { g "sed -n '$(( $1 + 1 )),\$p' $L" | sed 's/^[A-Z][a-z]* *[0-9]* //'; }
pt() { g "rpcinfo -p" | awk -v p=$1 -v t=$2 '$1==p && $3==t {print $4; exit}'; }
MON=$(ps -eo args | grep '[q]emu-system' | tr ' ' '\n' | grep -A1 '^-monitor$' | tail -1)
echo "qemu monitor: $MON"
mon() {
	case $MON in
	unix:*) a=${MON#unix:}; a=${a%%,*}; printf '%s\n' "$1" | socat - UNIX-CONNECT:$a ;;
	tcp:*) a=${MON#tcp:}; a=${a%%,*}; printf '%s\n' "$1" | nc -q 2 ${a%:*} ${a##*:} ;;
	*) echo "no monitor"; return 1 ;;
	esac
}
fwd() { mon "hostfwd_add $1:127.0.0.1:$2-:$3" >/dev/null; }
g 'uname -a; sha256 /usr/sbin/rpc.statd /usr/sbin/rpc.lockd /usr/sbin/rpcbind /usr/sbin/mountd'
fwd tcp 2049 2049; fwd udp 2049 2049; fwd tcp 47005 47005; fwd udp 47005 47005
fwd tcp 47201 $(pt 100024 tcp); fwd udp 47201 $(pt 100024 udp)
fwd tcp 47202 $(pt 100021 tcp); fwd udp 47202 $(pt 100021 udp)
fwd udp 47111 111; fwd tcp 47111 111
mon "info usernet" | grep -E '2049|47[0-9]{3}' | head -20

say "Linux client ($(uname -r)) mounting the patched server, v3 over tcp and udp"
sudo mkdir -p /mnt/nb
head -c 10485760 /dev/urandom >$W/rnd
for pr in tcp udp; do for e in /export /exportf; do
	sudo mount -t nfs -o vers=3,proto=$pr,port=2049,mountport=47005,mountproto=$pr,nolock 127.0.0.1:$e /mnt/nb || { echo "  mount $pr $e failed"; continue; }
	d=/mnt/nb/lx.$$; r=ok
	sudo mkdir $d || r=mkdir
	sudo cp $W/rnd $d/big && sudo cmp -s $W/rnd $d/big || r="$r cp/cmp"
	for i in $(seq 0 299); do sudo touch $d/e$(printf %04d $i)-$(printf "%0$(( (i % 3) * 60 + 1 ))d" $i); done
	n=$(sudo ls -f $d | wc -l); [ $n -eq 302 ] || r="$r ls=$n"
	sudo ln -s big $d/sl && [ "$(sudo readlink $d/sl)" = big ] || r="$r symlink"
	sudo ln $d/big $d/hl && sudo mv $d/hl $d/hl2 && sudo chmod 600 $d/hl2 || r="$r link/rename/chmod"
	sudo truncate -s 10 $d/big || r="$r truncate"
	sudo rm -rf $d || r="$r rm"
	echo "  $pr $e: $r"
	sudo umount /mnt/nb
done; done

say "statd from the other host: the four local procedures, over tcp and udp"
m=$(mark)
for pr in tcp udp; do for w in simu mon unmon unmonall; do
	NFST_PORT=47201 NFST_PROTO=$pr $T statd 127.0.0.1 $w nbself 2>&1 | sed "s/^/  [$pr] /"
done; done
g 'nfst statd 127.0.0.1 stat nbself'
sleep 1; since $m

say "lockd from the other host: NLM_SM_NOTIFY naming a client that holds a lock"
m=$(mark)
g 'nfst nlm 127.0.0.1 /export f lock nbself 100 1; echo "  server file: $(lk /export/f flocktry)"'
for pr in tcp udp; do NFST_PORT=47202 NFST_PROTO=$pr $T smnotify 127.0.0.1 nbself 3 2>&1 | sed "s/^/  [$pr] /"; done
sleep 2
g 'echo "  after (want: still locked) server file: $(lk /export/f flocktry)"'
g 'nfst nlm 127.0.0.1 /export f unlock nbself 100; echo "  server file: $(lk /export/f flocktry)"'
sleep 1; since $m

say "rpcbind CALLIT from the other host"
m=$(g "wc -l </var/log/authlog" | tr -d ' ')
NFST_PORT=47111 $T callit 127.0.0.1 100005 3 0 2>&1 | sed 's/^/  [10.0.2.2] mountd NULL (control): /'
NFST_PORT=47111 $T callit 127.0.0.1 100024 1 1 2>&1 | sed 's/^/  [10.0.2.2] SM_STAT: /'
NFST_PORT=47111 $T callit 127.0.0.1 100021 0 1 2>&1 | sed 's/^/  [10.0.2.2] NLM_SM_NOTIFY: /'
g "sed -n '$(( m + 1 )),\$p' /var/log/authlog" | sed 's/^[A-Z][a-z]* *[0-9]* //'
