#!/usr/bin/env python3
"""NFSv4.0 has no EXCHANGE_ID, so its clients are old ones (see exid.py):
the acl leaves OWNER_RIGHTS@ out, keeps it where it was when set, and
refuses it with NFS4ERR_BADOWNER, whatever vfs.nfsv4.exchid_extwho is,
unless the export says -extwho=new.  The number the xdacl had, 95, is one
the server does not know.  From pynfs's nfs4.0 directory, with "ssh
netbsd" reaching the server:
    exid40.py DIR
DIR is a directory on ZFS as a path from the server's root.  The lines
are the measurement; the last says how many were not as wanted.
"""
import os, struct, subprocess, sys, tempfile
sys.path.insert(0, os.getcwd())
import use_local
sys.path.insert(0, os.path.join(os.getcwd(), 'lib'))
import nfs4lib, nfs_ops, rpc.rpc as rpc
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import fattr4, stateid4, nfsace4
op = nfs_ops.NFS4ops()
nfs4lib.SHOW_TRAFFIC = 0

d = sys.argv[1].strip('/')
pid = '%d' % os.getpid()
SETFACL = '/var/tmp/aclu/setfacl'
GETFACL = '/var/tmp/aclu/getfacl'
fails = 0
def t(what, got, want):
    global fails
    ok = got == want
    n = lambda v: nfsstat4.get(v, v) if isinstance(v, int) and not isinstance(v, bool) else v
    print('%s %s: got %s, want %s' % ('ok    ' if ok else 'FAILED', what, n(got), n(want)))
    sys.stdout.flush()
    fails += not ok
def srv(cmd):
    r = subprocess.run(['ssh', 'netbsd', cmd], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()
def srv_script(text):
    with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as f:
        f.write(text)
    subprocess.run(['scp', '-q', f.name, 'netbsd:/var/tmp/exid40-step.sh'])
    os.unlink(f.name)
    return srv('sh /var/tmp/exid40-step.sh')

rc, out = srv_script('''set -e
export LD_LIBRARY_PATH=/lib
zfs list tank/en4 >/dev/null 2>&1 || zfs create -o aclmode=passthrough -o aclinherit=passthrough tank/en4
for f in /%(d)s/g%(p)s /tank/en4/g%(p)s; do
	echo a > $f
	%(sf)s -b $f
	%(sf)s -m owner_rights@:c::allow,u:2003:r::allow $f
done
cp /etc/exports /etc/exports.exid40
echo '/tank/en4 -maproot=root -noresvport -extwho=new' >> /etc/exports
kill -HUP $(cat /var/run/mountd.pid)
sleep 2
''' % {'d': d, 'p': pid, 'sf': SETFACL})
t('set up', rc, 0)
if rc:
    print(out)

c = nfs4lib.NFS4Client(b'exid40-' + pid.encode(), host=b'127.0.0.1', port=2049,
                       homedir=[b''], sec_list=[rpc.SecAuthSys(0, b'x', 0, 0, [])])
c.init_connection()
ZERO = stateid4(0, b'\0' * 12)
E = nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0, ACE4_READ_ACL, b'OWNER_RIGHTS@')
for bit in (0, 0x800):
    srv('sysctl -w vfs.nfsv4.exchid_extwho=%d' % bit)
    for fs, want in ((d, False), ('tank/en4', True)):
        p = [x.encode() for x in fs.split('/')] + [b'g' + pid.encode()]
        w = 'NFSv4.0, exchid_extwho=0x%x, /%s (%s)' % (bit, fs,
            '-extwho=new' if want else 'no option')
        r = c.compound(c.use_obj(p) + [op.getattr(nfs4lib.list2bitmap([FATTR4_ACL]))])
        t('%s: GETATTR acl' % w, r.status, NFS4_OK)
        if r.status != NFS4_OK:
            continue
        acl = r.resarray[-1].obj_attributes[FATTR4_ACL]
        t('%s: OWNER_RIGHTS@ shown' % w,
          any(e.who == b'OWNER_RIGHTS@' for e in acl), want)
        rest = [e for e in acl if e.who != b'OWNER_RIGHTS@']
        r = c.compound(c.use_obj(p) + [op.setattr(ZERO, {FATTR4_ACL: rest})])
        t('%s: SETATTR without it' % w, r.status, NFS4_OK)
        rc, out = srv('%s -q /%s' % (GETFACL, b'/'.join(p).decode()))
        t('%s: on the server afterwards, OWNER_RIGHTS@' % w,
          'owner_rights@' in out, not want)
        r = c.compound(c.use_obj(p) + [op.setattr(ZERO, {FATTR4_ACL: [E] + rest})])
        t('%s: SETATTR with it' % w, r.status,
          NFS4_OK if want else NFS4ERR_BADOWNER)
        srv('%s -m owner_rights@:c::allow /%s' % (SETFACL, b'/'.join(p).decode()))
    # 95, the number the xdacl had.
    r = c.compound(c.use_obj([x.encode() for x in d.split('/')]) +
                   [op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS, FATTR4_TYPE, 95]))])
    t('exchid_extwho=0x%x: GETATTR asking for 95 too' % bit, r.status, NFS4_OK)
    if r.status == NFS4_OK:
        t('exchid_extwho=0x%x: what came back' % bit,
          sorted(r.resarray[-1].obj_attributes.keys()),
          [FATTR4_SUPPORTED_ATTRS, FATTR4_TYPE])
    fa = fattr4(nfs4lib.list2bitmap([95]), struct.pack('>II', 0, 0))
    r = c.compound(c.use_obj([x.encode() for x in d.split('/')]) + [op.setattr(ZERO, fa)])
    t('exchid_extwho=0x%x: SETATTR of 95' % bit, r.status, NFS4ERR_ATTRNOTSUPP)
srv('sysctl -w vfs.nfsv4.exchid_extwho=0; mv /etc/exports.exid40 /etc/exports; '
    'kill -HUP $(cat /var/run/mountd.pid)')
print('unexpected: %d' % fails)
