#!/bin/sh
# Build setfacl and getfacl from this tree in the VM, with the tree's
# acl(3) text routines and <sys/acl.h> in place of libc's, so that they
# know owner_rights@.  On the stock kernel, while there is a network.
#   acl-user.sh SRC
set -eu
S=$1; W=/var/tmp/aclu
export PATH=$PATH:/usr/pkg/bin:/usr/pkg/sbin
export PKG_PATH=http://cdn.netbsd.org/pub/pkgsrc/packages/NetBSD/x86_64/11.0/All
/usr/sbin/pkg_add -u pkgin >/dev/null 2>&1 || :
pkgin -y install rsync >/dev/null 2>&1 || echo "no rsync"
mkdir -p "$W/inc"
# libc's own header, of which these files need nothing here.
: >"$W/inc/namespace.h"
P=$S/lib/libc/posix1e
CF="-O2 -D_ACL_PRIVATE -I$S/sys -I$W/inc -I$P"
cc $CF -o "$W/setfacl" "$S"/bin/setfacl/*.c "$P"/*.c >"$W/log" 2>&1 ||
    { tail -30 "$W/log"; exit 1; }
cc $CF -o "$W/getfacl" "$S"/bin/getfacl/*.c "$P"/*.c >>"$W/log" 2>&1 ||
    { tail -30 "$W/log"; exit 1; }
ls -l "$W/setfacl" "$W/getfacl"
