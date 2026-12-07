#!/usr/bin/env python3
"""The xdacl (see xdacl.py) is of 4.1 on.  In NFSv4.0 its number is one the
server does not know, whether vfs.nfsv4.xdacl is set or not: it is not in
supported_attrs, a GETATTR that asks for it gets nothing for it, and a
SETATTR of it is NFS4ERR_ATTRNOTSUPP.  From pynfs's nfs4.0 directory, with
"ssh netbsd" reaching the server:
    xdacl40.py DIR [NUMBER]
DIR is a directory on ZFS as a path from the server's root.  The lines are
the measurement; the exit status is 0.
"""
import os, struct, subprocess, sys
sys.path.insert(0, os.getcwd())
import use_local
sys.path.insert(0, os.path.join(os.getcwd(), 'lib'))
import nfs4lib, nfs_ops, rpc.rpc as rpc
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import fattr4, stateid4
op = nfs_ops.NFS4ops()
nfs4lib.SHOW_TRAFFIC = 0

d = sys.argv[1].strip('/').encode().split(b'/')
XDACL = int(sys.argv[2]) if len(sys.argv) > 2 else 95
pid = b'%d' % os.getpid()
fails = 0
def t(what, got, want):
    global fails
    ok = got == want
    n = lambda v: nfsstat4.get(v, v) if isinstance(v, int) and not isinstance(v, bool) else v
    print('%s %s: got %s, want %s' % ('ok    ' if ok else 'FAILED', what, n(got), n(want)))
    sys.stdout.flush()
    fails += not ok

c = nfs4lib.NFS4Client(b'xdacl40-' + pid, host=b'127.0.0.1', port=2049,
                       homedir=d, sec_list=[rpc.SecAuthSys(0, b'x', 0, 0, [])])
c.init_connection()
ZERO = stateid4(0, b'\0' * 12)
for a in (0, 1):
    subprocess.run(['ssh', 'netbsd', 'sysctl -w vfs.nfsv4.xdacl=%d' % a],
                   capture_output=True)
    w = 'NFSv4.0, vfs.nfsv4.xdacl=%d' % a
    r = c.compound(c.use_obj(d) + [op.getattr(nfs4lib.list2bitmap(
        [FATTR4_SUPPORTED_ATTRS, FATTR4_TYPE, XDACL]))])
    t('%s: GETATTR asking for %d too' % (w, XDACL), r.status, NFS4_OK)
    if r.status == NFS4_OK:
        at = r.resarray[-1].obj_attributes
        t('%s: what came back' % w, sorted(at.keys()),
          [FATTR4_SUPPORTED_ATTRS, FATTR4_TYPE])
        sup = nfs4lib.bitmap2list(at[FATTR4_SUPPORTED_ATTRS])
        t('%s: supported_attrs past mounted_on_fileid' % w,
          [x for x in sup if x > FATTR4_MOUNTED_ON_FILEID], [])
    # An nfsacl41 with no flags and no ACEs.
    fa = fattr4(nfs4lib.list2bitmap([XDACL]), struct.pack('>II', 0, 0))
    r = c.compound(c.use_obj(d) + [op.setattr(ZERO, fa)])
    t('%s: SETATTR of %d' % (w, XDACL), r.status, NFS4ERR_ATTRNOTSUPP)
subprocess.run(['ssh', 'netbsd', 'sysctl -w vfs.nfsv4.xdacl=0'], capture_output=True)
print('unexpected: %d' % fails)
