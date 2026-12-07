#!/usr/bin/env python3
"""The SETATTR after an EXCLUSIVE4 create, RFC 8881 s6.4.3, case 4, where
the new file inherits OWNER_RIGHTS@ (draft-ietf-nfsv4-acls-update-06
8.4.3) and its owner has no write_acl: which SETATTR the server lets
through, and how often.  NFSv4.0.  From pynfs's nfs4.0 directory:
    excl40.py AREA CONTROL
AREA is a directory whose ACL has OWNER_RIGHTS@ and an entry for group
3000, both inherited by files; CONTROL has the group's entry alone.  Both
as paths from the server's root.  Last, a who no server knows, which is
NFS4ERR_BADOWNER by draft-ietf-nfsv4-acls-update-06 8.4.3.2.  EXCL_INHERITS=0 in the environment says
the server gives a file made by EXCLUSIVE4 nothing of its directory's ACL,
so that its owner is free to chmod it afterwards too.  The lines are the
measurement; the exit status is 0.
"""
import os, sys
sys.path.insert(0, os.getcwd())
import use_local
sys.path.insert(0, os.path.join(os.getcwd(), 'lib'))
import nfs4lib, nfs_ops, rpc.rpc as rpc
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import nfsace4, stateid4, settime4
op = nfs_ops.NFS4ops()
nfs4lib.SHOW_TRAFFIC = 0

area = sys.argv[1].strip('/').encode().split(b'/')
control = sys.argv[2].strip('/').encode().split(b'/')
pid = b'%d' % os.getpid()
# What the owner's chmod gets once nothing lets it through.
LATER = NFS4ERR_PERM if os.environ.get('EXCL_INHERITS', '1') == '1' else NFS4_OK
fails = 0
def t(name, got, want):
    global fails
    want = want if isinstance(want, (list, tuple)) else [want]
    ok = got in want
    print('%s %s: got %s, want %s' % ('ok    ' if ok else 'FAILED', name,
          nfsstat4.get(got, got), [nfsstat4.get(w, w) for w in want]))
    sys.stdout.flush()
    fails += not ok

def client(tag, uid, gid, gids):
    c = nfs4lib.NFS4Client(b'excl-' + tag + pid, host=b'127.0.0.1',
                           port=2049, homedir=area,
                           sec_list=[rpc.SecAuthSys(0, b'x', uid, gid, gids)])
    c.init_connection()
    return c
root = client(b'root', 0, 0, [])
m1 = client(b'm1', 2001, 2000, [3000, 3001])
m2 = client(b'm2', 2002, 2000, [3000])

ZERO = stateid4(0, b'\0' * 12)
n = [0]
def name(s):
    n[0] += 1
    return b'x%s-%s%d' % (pid, s, n[0])
def make(c, d, s, how, attrs={}):
    """Returns the path, the filehandle and the open stateid."""
    p = d + [name(s)]
    r = c.create_file(p[-1], p, attrs=attrs, mode=how, verifier=b'12345678',
                      deny=OPEN4_SHARE_DENY_NONE)
    if r.status != NFS4_OK:
        t('create ' + p[-1].decode(), r.status, NFS4_OK)
        return p, None, None
    fh, sid = c.confirm(p[-1], r)
    return p, fh, sid
def setattr(c, fh, attrs):
    return c.compound([op.putfh(fh), op.setattr(ZERO, attrs)]).status
def look(what, fh):
    a = root.do_getattrdict(fh, [FATTR4_MODE, FATTR4_ACL])
    whos = [e.who.decode() for e in a.get(FATTR4_ACL, [])]
    print('       %s: mode %04o, OWNER_RIGHTS@ %d, group 3000 %d, who %s' % (
          what, a.get(FATTR4_MODE, 0o7777), whos.count('OWNER_RIGHTS@'),
          whos.count('3000'), ' '.join(whos)))
    sys.stdout.flush()
    return a
MODE = lambda m: {FATTR4_MODE: m}
PLAIN = [nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0, 0x1601bf, b'OWNER@'),
         nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0, 0x120081, b'EVERYONE@')]

print('# 1. EXCLUSIVE4, then the SETATTR of the mode, twice')
p, fh, sid = make(m1, area, b'a', EXCLUSIVE4)
if fh:
    look('as created', fh)
    t('1 SETATTR mode by another member first', setattr(m2, fh, MODE(0o666)),
      NFS4ERR_PERM)
    t('1 SETATTR mode by the owner, s6.4.3 case 4', setattr(m1, fh, MODE(0o640)),
      NFS4_OK)
    # With aclmode=passthrough the group bits of the mode come from the
    # ACL, here as in the control below, so the mode is only shown.
    look('after it', fh)
    t('1 a second SETATTR mode by the owner', setattr(m1, fh, MODE(0o600)),
      LATER)
    look('after that', fh)
    m1.close_file(p[-1], fh, sid)

print('# 2. EXCLUSIVE4, CLOSE, then the SETATTR')
p, fh, sid = make(m1, area, b'b', EXCLUSIVE4)
if fh:
    m1.close_file(p[-1], fh, sid)
    t('2 SETATTR mode after CLOSE', setattr(m1, fh, MODE(0o640)), LATER)

print('# 3. UNCHECKED4 with a mode, then the SETATTR')
p, fh, sid = make(m1, area, b'c', UNCHECKED4, MODE(0o644))
if fh:
    t('3 SETATTR mode after UNCHECKED4', setattr(m1, fh, MODE(0o600)),
      NFS4ERR_PERM)
    m1.close_file(p[-1], fh, sid)

print('# 4. EXCLUSIVE4, then a SETATTR of an ACL without OWNER_RIGHTS@')
p, fh, sid = make(m1, area, b'd', EXCLUSIVE4)
if fh:
    t('4 SETATTR acl by the owner, s6.4.3 case 4',
      setattr(m1, fh, {FATTR4_ACL: PLAIN}), NFS4_OK)
    look('after it', fh)
    m1.close_file(p[-1], fh, sid)

print('# 5. EXCLUSIVE4, SETATTR, then the same OPEN again')
p, fh, sid = make(m1, area, b'e', EXCLUSIVE4)
if fh:
    t('5 SETATTR mode', setattr(m1, fh, MODE(0o640)), NFS4_OK)
    r = m1.create_file(p[-1], p, attrs={}, mode=EXCLUSIVE4,
                       verifier=b'12345678', deny=OPEN4_SHARE_DENY_NONE)
    t('5 the OPEN again, same verifier', r.status, [NFS4_OK, NFS4ERR_EXIST])
    if r.status == NFS4_OK:
        fh, sid = m1.confirm(p[-1], r)
    t('5 SETATTR mode after it', setattr(m1, fh, MODE(0o600)), LATER)
    m1.close_file(p[-1], fh, sid)

print('# 6. EXCLUSIVE4, a SETATTR of the access time alone, then the mode')
p, fh, sid = make(m1, area, b'f', EXCLUSIVE4)
if fh:
    t('6 SETATTR time_access_set', setattr(m1, fh,
      {FATTR4_TIME_ACCESS_SET: settime4(SET_TO_SERVER_TIME4)}), NFS4_OK)
    t('6 SETATTR mode', setattr(m1, fh, MODE(0o640)), NFS4_OK)
    t('6 SETATTR mode again', setattr(m1, fh, MODE(0o600)), LATER)
    m1.close_file(p[-1], fh, sid)

print('# 7. the control, without OWNER_RIGHTS@: the owner may chmod')
p, fh, sid = make(m1, control, b'g', EXCLUSIVE4)
if fh:
    look('as created', fh)
    t('7 SETATTR mode', setattr(m1, fh, MODE(0o640)), NFS4_OK)
    t('7 SETATTR mode again', setattr(m1, fh, MODE(0o600)), NFS4_OK)
    look('after them', fh)
    m1.close_file(p[-1], fh, sid)

print('# 8. a special who the server does not know, RFC 8881 s5.9')
p, fh, sid = make(m1, control, b'h', UNCHECKED4, MODE(0o644))
if fh:
    t('8 SETATTR acl with SOMEBODY@', setattr(root, fh, {FATTR4_ACL: PLAIN +
      [nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0, ACE4_READ_DATA, b'SOMEBODY@')]}),
      NFS4ERR_BADOWNER)
    m1.close_file(p[-1], fh, sid)
print('unexpected: %d' % fails)
