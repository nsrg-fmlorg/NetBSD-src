#!/bin/sh
# In the VM: cp of this tree, built with the tree's acl(3) as acl-user.sh
# builds setfacl and getfacl, beside the release's /bin/cp, on ZFS with
# OWNER_RIGHTS@, CREATOR_OWNER@ and CREATOR_GROUP@, and copying to a pool
# without the feature, to FFS with NFSv4 ACLs (/export/acl) and to FFS
# without ACLs (/var/tmp).  What each copy holds is read with the tree's
# getfacl, which uses ACL_TYPE_NFS4X.  The last line is "unexpected: N".
#   tools-local.sh SRC [PCX]
S=$1; PCX=${2:-18}; W=/var/tmp/aclu
export LD_LIBRARY_PATH=/lib
export PATH=$PATH:/usr/pkg/bin
P=$S/lib/libc/posix1e
CF="-O2 -D_ACL_PRIVATE -D_PC_ACL_NFS4X=$PCX -I$S/sys -I$W/inc -I$P"
L=$(ls "$P"/*.c | grep -v /acl_compat.c)
cc $CF -o "$W/cp" "$S"/bin/cp/*.c $L >"$W/cp.log" 2>&1 ||
    { grep -n 'error' "$W/cp.log" | head -20; echo "unexpected: cp not built"; exit 1; }
G=$W/getfacl; SF=$W/setfacl; C=$W/cp
# The members of ownerrights-linux.sh, which "only=tools" does not run.
id m1 >/dev/null 2>&1 || { groupadd -g 3000 proj; groupadd -g 3001 solo
	useradd -u 2001 -g 100 -G proj,solo m1; useradd -u 2002 -g 100 -G proj m2
	useradd -u 2003 -g 100 out; }
uname -v | cut -c1-70
ls -l $C
U=0
ck() {
	if [ "$2" = "$3" ]; then echo "  ok: $1 ($2)"
	else echo "  UNEXPECTED: $1: got $2, want $3"; U=$((U + 1)); fi
}
run() { echo "\$ $*"; o=$("$@" 2>&1); r=$?; [ -z "$o" ] || printf '%s\n' "$o" | sed 's/^/    /'; echo "    rc=$r"; return $r; }
whole() { $G -q "$1" 2>&1 | tr '\n' ' ' | sed 's/  */ /g'; }
next() { $G -q "$1" 2>/dev/null | grep -c -E 'owner_rights@|creator_(owner|group)@'; }

zfs create -o aclmode=passthrough -o aclinherit=passthrough tank/t2
dd if=/dev/zero of=/var/tmp/tank2.img bs=1m count=256 2>/dev/null
zpool create -f -o feature@acl_owner_rights=disabled tank2 /var/tmp/tank2.img
zfs set aclmode=passthrough tank2; zfs set aclinherit=passthrough tank2
zpool get -H feature@acl_owner_rights tank tank2
mkdir -p /tank/x/src; T0=/var/tmp/cpt; mkdir -p $T0
F1A='owner_rights@:c::allow,group:proj:rw::allow,user:out:r::allow,owner@:rw::allow,everyone@:r::allow'
D1A='creator_owner@:rw:fi:allow,creator_group@:r:di:allow,owner_rights@:c:fd:allow,owner@:full_set::allow,everyone@:rx::allow'
F0A='group:proj:rw::allow,owner@:rw::allow,everyone@:r::allow'
X=/tank/x/src
rm -rf $X/*
echo f1 > $X/f1; chown m1:proj $X/f1; $SF -b $X/f1; $SF -m "$F1A" $X/f1
mkdir $X/d1; chown m1:proj $X/d1; $SF -b $X/d1; $SF -m "$D1A" $X/d1
echo f0 > $X/f0; chown m1:proj $X/f0; $SF -b $X/f0; $SF -m "$F0A" $X/f0
echo "  f1: $(whole $X/f1)"; echo "  d1: $(whole $X/d1)"
ND1=$(next $X/d1)
echo "  the release's getfacl of f1:"; /bin/getfacl -q $X/f1 | sed 's/^/    /'

for c in /bin/cp $C; do
	for t in /tank/t2 /tank2 /export/acl $T0; do
		D=$t/cp; rm -rf $D; mkdir -p $D
		echo "--- $c -p f1 -> $t"; run $c -p $X/f1 $D/f1; r=$?; echo "    $(whole $D/f1)"
		n=$(next $D/f1)
		echo "--- $c -pR d1 -> $t"; run $c -pR $X/d1 $D/d1; rd=$?; echo "    $(whole $D/d1)"
		nd=$(next $D/d1)
		if [ $c = /bin/cp ]; then
			[ $t = /tank/t2 ] && ck "release cp -p f1 to $t: entries" $n 0
			continue
		fi
		case $t in
		/tank/t2) ck "cp -p f1 to $t: rc" $r 0; ck "cp -p f1 to $t: entries" $n 1
			ck "cp -pR d1 to $t: rc" $rd 0; ck "cp -pR d1 to $t: entries" $nd $ND1;;
		/tank2|/export/acl) ck "cp -p f1 to $t: refused" $r 1;;
		esac
	done
done
echo "--- the release's cp with an ACL with none of the entries (the behaviour to match)"
for t in /tank2 /export/acl $T0; do
	D=$t/cp0; rm -rf $D; mkdir -p $D; run /bin/cp -p $X/f0 $D/f0; echo "    $(whole $D/f0)"
done
echo "--- f0 into an area that inherits OWNER_RIGHTS@"
for c in /bin/cp $C; do
	A=/tank/t2/area; rm -rf $A; mkdir -p $A; chown root:proj $A
	$SF -m 'owner_rights@:c:fd:allow,group:proj:full_set:fd:allow' $A
	run $c -p $X/f0 $A/f0; echo "    $(whole $A/f0)"
	ck "$c -p f0 keeps the inherited OWNER_RIGHTS@" $(next $A/f0) 1
done
zpool destroy tank2
echo; echo "unexpected: $U"
