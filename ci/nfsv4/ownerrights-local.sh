#!/bin/sh
# In the VM: owner_rights@ through the tree's setfacl and getfacl, an area
# with it in tank/d, whose aclmode is discard, and the line ZFS writes to
# the kernel log when a chmod there takes the group's entries away: one
# line for a mounted dataset, however many files.
export LD_LIBRARY_PATH=/lib
export PATH=/var/tmp/aclu:$PATH:/usr/pkg/bin
N=10000
GRP='g:proj:rwxpDdaARWcs:fd:allow'
ORI='owner_rights@:c:fd:allow'
uname -v | cut -c1-70
which setfacl getfacl
[ -x /var/tmp/aclu/setfacl ] || { echo "the tree's setfacl was not built"; exit 1; }
zfs get -H -o name,property,value aclmode,aclinherit tank/x tank/d
area() {
	mkdir -p $1; chown root:proj $1; chmod 770 $1
	setfacl -m "$2" $1; echo "  setfacl on $1 rc=$?"
	getfacl -q $1 | sed 's/^/    /'
}
lines() { dmesg | grep -c 'as aclmode=discard has it'; }
echo "--- the area the Linux client made, as the tree's getfacl shows it"
getfacl -q /tank/x/or | sed 's/^/    /'
echo "--- areas made here"
area /tank/d/or "$ORI,$GRP"
# One for rsync -a, which makes it like its source, a directory of root's.
area /tank/d/many "$ORI,$GRP"
area /tank/d/stock "$GRP"
area /tank/x/lor "$ORI,$GRP"
su -m m1 -c "sh -c 'echo a > /tank/x/lor/f'"
getfacl -q /tank/x/lor/f | sed 's/^/    /'
su -m m1 -c "chmod 600 /tank/x/lor/f"; echo "  chmod by the owner rc=$?"
su -m m1 -c "setfacl -m u:out:r::allow /tank/x/lor/f"; echo "  setfacl by the owner rc=$?"
echo "--- $N files by m1 in tank/d/many, then root's rsync -a over them"
rm -rf /var/tmp/many; mkdir /var/tmp/many
(cd /var/tmp/many && jot $N | xargs touch)
(cd /var/tmp/many && su -m m1 -c "cp -R . /tank/d/many/")
(cd /var/tmp/many && jot $N | xargs chmod 600)
echo "  files: $(ls /tank/d/many | wc -l)"
getfacl -q /tank/d/many/1 | sed 's/^/    /'
echo "  lines before: $(lines)"
rsync -a /var/tmp/many/ /tank/d/many/; echo "  rsync rc=$?"
getfacl -q /tank/d/many/1 | sed 's/^/    /'
(cd /tank/d/many && jot $N | xargs getfacl -q) >/var/tmp/note-acls.txt
echo "  files left with the group's entry: $(grep -c 'group:proj' /var/tmp/note-acls.txt)"
echo "  files with owner_rights@: $(grep -c 'owner_rights@' /var/tmp/note-acls.txt)"
echo "  lines after: $(lines)"
echo "--- aclmode=passthrough: nothing is lost"
chmod 640 /tank/x/lor/f; getfacl -q /tank/x/lor/f | sed 's/^/    /'
echo "  lines: $(lines)"
echo "--- aclmode=discard without OWNER_RIGHTS@: as it always was"
su -m m1 -c "sh -c 'echo a > /tank/d/stock/f'"
chmod 640 /tank/d/stock/f; getfacl -q /tank/d/stock/f | sed 's/^/    /'
echo "  lines: $(lines)"
dmesg | grep 'as aclmode=discard has it' | sed 's/^/    /'
rm -rf /var/tmp/many /var/tmp/note-acls.txt
rm -rf /tank/d/many
