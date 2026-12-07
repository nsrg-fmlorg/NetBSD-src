#!/bin/sh
# In the VM: the two types of an NFSv4 ACL on the server itself.  The
# release's setfacl, getfacl, cp and tar ask for ACL_TYPE_NFS4 and know
# nothing of owner_rights@; the tree's setfacl and getfacl ask for
# ACL_TYPE_NFS4X.  What does each see, what is left after each has
# written, what do the tools that copy ACLs carry, and how often does ZFS
# say that a caller of the old type wrote over a hidden entry.  On
# datasets of its own, as that is said once for a mounted dataset.
export LD_LIBRARY_PATH=/lib
N=/var/tmp/aclu
RAW=$N/aclraw
GRP='g:proj:rwxpDdaARWcs:fd:allow'
ORI='owner_rights@:c:fd:allow'
DS=tank/l$$; DS2=tank/m$$
D=/$DS/area; P=/$DS/plain; D2=/$DS2/area
T=/var/tmp/xl$$
mkdir -p $T
groupadd -g 3000 proj 2>/dev/null; useradd -u 2001 -g 100 -G proj m1 2>/dev/null
useradd -u 2003 -g 100 out 2>/dev/null
uname -v | cut -c1-70
sysctl vfs.generic.acl_nfs4_extwho
ls -l /bin/getfacl /bin/setfacl /bin/cp /bin/tar $N/getfacl $N/setfacl | awk '{print "  " $5, $6, $7, $8, $9, $10, $11}'
new() { $N/getfacl -q "$1" 2>&1; }
old() { /bin/getfacl -q "$1" 2>&1; }
# The tags in order, as ACL_TYPE_NFS4X has them.
tags() { new "$1" | awk -F: '{ sub(/^ +/, "", $1); printf "%s%s ", $1, ($1 == "user" || $1 == "group") ? ":" $2 : "" } END { print "" }'; }
nori() { new "$1" | grep -c owner_rights@; }
lines() { dmesg | grep -c 'is not shown its OWNER_RIGHTS@'; }
same() { new "$2" >$T/after; if cmp -s "$3" $T/after; then echo "  $1: the ACL is as it was";
	else echo "  $1: the ACL CHANGED"; diff "$3" $T/after | sed 's/^/    /'; fi; }
run() { o=$("$@" 2>&1); r=$?; echo "  rc=$r $*" | cut -c1-110; [ -z "$o" ] || echo "$o" | head -3 | sed 's/^/    out: /'; }
area() { mkdir -p $1; chown root:proj $1; chmod 770 $1; $N/setfacl -m "$2" $1 || echo "  setfacl on $1 failed"; }

zfs create -o aclmode=passthrough -o aclinherit=passthrough $DS
zfs create -o aclmode=passthrough -o aclinherit=passthrough $DS2
chmod 1777 /$DS /$DS2
echo "--- pathconf, on ZFS and on the root file system"
$RAW pc /$DS; $RAW pc /
area $D "$ORI,$GRP"; area $P "$GRP"; area $D2 "$ORI,$GRP"
echo "--- the area, by the tree's getfacl (ACL_TYPE_NFS4X) and the release's (ACL_TYPE_NFS4)"
new $D | sed 's/^/  new | /'; old $D | sed 's/^/  old | /'
su -m m1 -c "sh -c 'umask 022; echo a > $D/f'"
echo "--- a file a member made in it"
new $D/f | sed 's/^/  new | /'; old $D/f | sed 's/^/  old | /'
echo "  entries by the system call: type 4 $($RAW get 4 $D/f | wc -l | tr -d ' '), with tag 0x80 $($RAW get 4 $D/f | grep -c 'tag 0x80');" \
    "type 5 $($RAW get 5 $D/f | wc -l | tr -d ' '), with tag 0x80 $($RAW get 5 $D/f | grep -c 'tag 0x80')"
echo "  lines in the log so far: $(lines)"

echo "--- root reads as the old type and sets that back unchanged (system calls)"
new $D/f >$T/before; run $RAW copy 4 4 $D/f; same "copy 4 4" $D/f $T/before
echo "  lines in the log: $(lines)"
echo "--- root gives the old type the entry it was not shown: EINVAL"
run $RAW copy 5 4 $D/f; same "copy 5 4" $D/f $T/before
echo "--- the same through the new type: as given"
run $RAW copy 5 5 $D/f; same "copy 5 5" $D/f $T/before
echo "--- the release's getfacl | setfacl -M, and its setfacl -m, -x and -b, as root"
old $D/f >$T/acl.txt; run /bin/setfacl -M $T/acl.txt $D/f; same "setfacl -M" $D/f $T/before
run /bin/setfacl -m u:out:r::allow $D/f; echo "  $(tags $D/f)"
run /bin/setfacl -x u:out:r::allow $D/f; same "after -m and -x" $D/f $T/before
run /bin/setfacl -b $D/f; echo "  $(tags $D/f)  owner_rights@: $(nori $D/f)"
echo "  lines in the log: $(lines)"
echo "--- where the hidden entry stands: first, between, last; an entry added in front and taken out again by the release's setfacl"
for i in 0 1 3; do
	f=$P/p$i; rm -f $f; echo a >$f; chown m1 $f
	$N/setfacl -b $f
	$N/setfacl -a $i owner_rights@:c::allow $f
	echo "  at $i: $(tags $f)"
	new $f >$T/b$i
	/bin/setfacl -a 0 u:out:r::allow $f; echo "    release -a 0: rc=$? $(tags $f)"
	/bin/setfacl -x 0 $f; echo "    release -x 0: rc=$? $(tags $f)"
	same "    at $i" $f $T/b$i
done
echo "--- the owner, a member: chmod and setfacl by either tool"
rm -f $D/f; su -m m1 -c "sh -c 'umask 022; echo a > $D/f'"; new $D/f >$T/before
run su -m m1 -c "chmod 600 $D/f"
run su -m m1 -c "/bin/setfacl -m u:out:r::allow $D/f"
run su -m m1 -c "$N/setfacl -m u:out:r::allow $D/f"
run su -m m1 -c "$N/setfacl -x owner_rights@:c::allow $D/f"
same "the member's attempts" $D/f $T/before
echo "--- root takes owner_rights@ out and puts it back, with the tree's setfacl"
i=$(new $D/f | grep -n owner_rights@ | cut -d: -f1); i=$((i - 1))
run $N/setfacl -x $i $D/f; echo "  owner_rights@: $(nori $D/f)"
run $N/setfacl -a $i owner_rights@:c::allow $D/f; echo "  owner_rights@: $(nori $D/f)  $(tags $D/f)"
echo "--- the tree's setfacl -b: the trivial ACL, as asked"
cp $D/f $D/fb; run $N/setfacl -b $D/fb; echo "  $(tags $D/fb)"

echo "--- the release's tools that copy ACLs, as root: into the area, and out of it"
rm -f $D/f; su -m m1 -c "sh -c 'umask 022; echo a > $D/f'"
show() { echo "  $1: $(ls -l $1 | awk '{print $1, $3":"$4}')  owner_rights@ $(nori $1)  $(tags $1)"; }
show $D/f
run cp -p $D/f $D/cp-in; show $D/cp-in
run cp -p $D/f $P/cp-out; show $P/cp-out
run cp $D/f $P/cp-noacl; show $P/cp-noacl
(cd $D && tar -cpf $T/t.tar f)
mkdir -p $D/tar $P/tar
run tar -xpf $T/t.tar -C $D/tar; show $D/tar/f
run tar -xpf $T/t.tar -C $P/tar; show $P/tar/f
cp -p $D/f $D/mv1; run mv $D/mv1 $D2/mv-in; show $D2/mv-in
cp -p $D/f $D/mv2; mkdir -p /$DS2/plain; chmod 777 /$DS2/plain
run mv $D/mv2 /$DS2/plain/mv-out; show /$DS2/plain/mv-out
run install -m 640 $D/f $P/inst; show $P/inst
echo "--- and as the member, inside the area"
run su -m m1 -c "cp -p $D/f $D/cp-m"; [ -f $D/cp-m ] && show $D/cp-m
run su -m m1 -c "tar -xpf $T/t.tar -C $D/tar"; show $D/tar/f
echo "--- what ZFS has logged: once for $DS, and once for $DS2 when a caller of the old type first writes there"
echo "  lines: $(lines)"
dmesg | grep 'is not shown its OWNER_RIGHTS@' | sed 's/^/    /'
su -m m1 -c "sh -c 'echo a > $D2/g'"; $RAW copy 4 4 $D2/g; echo "  after the first such write on $DS2: $(lines)"
$RAW copy 4 4 $D2/g; echo "  after a second: $(lines)"
zfs unmount $DS2 && zfs mount $DS2 && $RAW copy 4 4 $D2/g; echo "  after unmount, mount and another: $(lines)"

echo "--- vfs.generic.acl_nfs4_extwho=1: the old type carries everything, as it did"
sysctl -w vfs.generic.acl_nfs4_extwho=1
echo "  entries by the system call: type 4 with tag 0x80 $($RAW get 4 $D/f | grep -c 'tag 0x80')"
old $D/f | sed 's/^/  old | /'
run $RAW copy 5 4 $D/f
n=$(lines); run /bin/setfacl -m u:out:r::allow $D/f; echo "  owner_rights@ $(nori $D/f)  $(tags $D/f)  lines added: $(($(lines) - n))"
sysctl -w vfs.generic.acl_nfs4_extwho=0

echo "--- a pool without the feature: no ACL_TYPE_NFS4X to speak of"
dd if=/dev/zero of=/var/tmp/tank2.img bs=1m count=128 2>/dev/null
zpool create -f -o feature@acl_owner_rights=disabled tank2 /var/tmp/tank2.img &&
{
	zpool get -H -o value feature@acl_owner_rights tank2
	$RAW pc /tank2
	echo a >/tank2/f
	run $N/setfacl -m owner_rights@:c::allow /tank2/f
	run $N/setfacl -m u:out:r::allow /tank2/f; echo "  $(tags /tank2/f)"
	zpool destroy tank2
}
rm -f /var/tmp/tank2.img
zfs destroy -r $DS; zfs destroy -r $DS2
rm -rf $T
