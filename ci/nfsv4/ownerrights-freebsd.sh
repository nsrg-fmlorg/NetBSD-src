#!/bin/sh
# OWNER_RIGHTS@ from the FreeBSD NFSv4 client, run as root in the FreeBSD
# VM with 127.0.0.1:2049 forwarded to the server.  The area /tank/x/or was
# made by ownerrights-linux.sh.  What does a client that does not know the
# who show, does a member's chmod fail, and does writing the ACL back keep
# OWNER_RIGHTS@?
uname -a
pw groupadd proj -g 3000; pw groupadd solo -g 3001
pw groupshow users >/dev/null 2>&1 || pw groupadd users -g 100
pw useradd m1 -u 2001 -g 100 -G proj,solo -m; pw useradd m2 -u 2002 -g 100 -G proj -m
pw useradd out -u 2003 -g 100 -m
sysctl vfs.nfs.enable_uidtostring=1 >/dev/null 2>&1
m=/mnt/or
mkdir -p /mnt
# Every operation on the mount under a limit, with the time; see
# ownerrights-linux.sh.
TMO=${TMO:-60}
tmo() {
	timeout -k 5 $TMO "$@"; _r=$?
	[ $_r -ne 124 ] && [ $_r -ne 137 ] || { echo "  TIMEOUT ${TMO}s at $(date +%T): $*" | cut -c1-160
	    procstat -kk $(pgrep -U 2001,2002,2003) 2>/dev/null | cut -c1-200 | head -20 | sed 's/^/    /'; }
	return $_r
}
mount -t nfs -o nfsv4,minorversion=1,port=2049,tcp 127.0.0.1:/tank/x /mnt; echo "mount rc=$?"
mount | grep /mnt
as() { t0=$(date +%s); o=$(tmo su -m "$1" -c "$2" 2>&1 </dev/null); r=$?
	echo "  rc=$r $1: $2 [$(date +%T) $(($(date +%s) - t0))s]" | cut -c1-140
	[ -z "$o" ] || echo "$o" | head -4 | sed 's/^/    out: /' | cut -c1-150; }
state() {
	stat -f '  mode %Sp owner %Su:%Sg' "$1"
	for v in m1 m2 out; do
		tmo su -m $v -c "cat $1" >/dev/null 2>&1 && r=r || r=-
		tmo su -m $v -c "sh -c ': >> $1'" >/dev/null 2>&1 && w=w || w=-
		printf '  %s:%s%s' $v $r $w
	done; echo
	echo "  content: $(tr '\n' '|' <"$1" | cut -c1-40)"
}
fresh() { tmo rm -f "$1"; tmo su -m m1 -c "umask 022; echo a > $1"; }
echo "--- the area and a file in it, as FreeBSD shows them"
getfacl $m; echo "  getfacl rc=$?"
fresh $m/f; getfacl $m/f; echo "  getfacl rc=$?"; state $m/f
echo "--- for comparison, a file in the area without OWNER_RIGHTS@"
fresh /mnt/stock/f; getfacl /mnt/stock/f; echo "  getfacl rc=$?"
for c in "chmod 600 $m/f" "chmod 666 $m/f" "setfacl -m u:out:r::allow $m/f" \
    "cp -p /etc/hosts $m/f" "install -m 640 /etc/hosts $m/f" \
    "sh -c 'echo new > $m/t && mv $m/t $m/f'"; do
	fresh $m/f; as m1 "$c"; getfacl -q $m/f 2>&1 | sed 's/^/    /'; state $m/f
done
echo "--- root writes the ACL back as FreeBSD read it (getfacl | setfacl -M), then adds an entry"
fresh $m/f; getfacl -q $m/f > /tmp/acl.txt; echo "  getfacl rc=$? lines=$(wc -l < /tmp/acl.txt)"; cat /tmp/acl.txt | sed 's/^/    /'
setfacl -b -M /tmp/acl.txt $m/f; echo "  setfacl -M rc=$?"; getfacl -q $m/f 2>&1 | sed 's/^/    /'
fresh $m/g; setfacl -m u:out:r::allow $m/g; echo "  setfacl -m rc=$?"; getfacl -q $m/g 2>&1 | sed 's/^/    /'
# Where the acl attribute does not carry OWNER_RIGHTS@ nothing here can
# show whether it is still on the two files, but the owner can tell: with
# it, and with no owner@ entry that grants write_acl in so many words, as
# there is none on a file made in the area, the chmod is EPERM.
echo "--- the owner's chmod of the two files root wrote the ACL of"
as m1 "chmod 600 $m/f"; as m1 "chmod 600 $m/g"
# ownerrights-truth.sh on the server, if it is running, reads the names in
# ask and leaves what the tree's getfacl says of them in answer.  The
# client may go on believing for a while that answer is not there.
echo "--- the ACLs of the two as the server has them"
fresh $m/f; getfacl -q $m/f > /tmp/acl.txt; setfacl -b -M /tmp/acl.txt $m/f
fresh $m/g; setfacl -m u:out:r::allow $m/g
fresh $m/h; setfacl -b $m/h; echo "  setfacl -b on a third rc=$?"
echo "f g h" > $m/ask
i=0; while [ $i -lt 90 ] && ! cat $m/answer > /tmp/answer 2>/dev/null; do sleep 2; i=$((i + 2)); ls $m >/dev/null; done
if [ -s /tmp/answer ]; then sed 's/^/    server: /' /tmp/answer; else echo "    (no answer)"; fi
rm -f $m/answer $m/ask
umount /mnt
