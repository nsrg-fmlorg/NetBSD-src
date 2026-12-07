#!/bin/sh
# In the VM, in the background: tell a client that cannot see
# OWNER_RIGHTS@ what the ACLs it wrote are now.  The client writes names
# to ask in the area; what the tree's getfacl (ACL_TYPE_NFS4X) says of
# them is left in answer.  It gives up after an hour.
#   ownerrights-truth.sh AREA
export LD_LIBRARY_PATH=/lib
D=$1; G=/var/tmp/aclu/getfacl
i=0
while [ $i -lt 1800 ]; do
	if [ -f "$D/ask" ]; then
		for f in $(cat "$D/ask"); do
			echo "# $f"
			$G -q "$D/$f" 2>&1
		done >"$D/answer.new"
		mv "$D/answer.new" "$D/answer"
		rm -f "$D/ask"
	fi
	sleep 2
	i=$((i + 1))
done
