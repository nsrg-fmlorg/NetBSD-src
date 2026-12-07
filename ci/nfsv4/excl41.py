#!/usr/bin/env python3
"""As excl40.py, for NFSv4.1: EXCLUSIVE4_1 carries its attributes and gets
no SETATTR let through after it; EXCLUSIVE4 does, and only from the client
that did the OPEN.  From pynfs's nfs4.1 directory: excl41.py AREA.
EXCL_INHERITS as for excl40.py.  The lines are the measurement.
"""
import os, sys, time
import nfs_ops, nfs4client, nfs4lib
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from rpc.security import AuthSys
from server41tests.environment import create_file, close_file, use_obj
op = nfs_ops.NFS4ops()

area = sys.argv[1].strip('/').encode().split(b'/')
stamp = b'%d' % os.getpid()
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

def session(tag, uid, gid, gids):
    c = nfs4client.NFS4Client(b'127.0.0.1', 2049, 1)
    c.set_cred(AuthSys().init_cred(uid=uid, gid=gid, name=b'x', gids=gids))
    return c.new_client_session(b'excl41-' + tag + stamp)
root = session(b'root', 0, 0, [])
m1 = session(b'm1', 2001, 2000, [3000, 3001])
m1b = session(b'm1b', 2001, 2000, [3000, 3001])

ZERO = stateid4(0, b'\0' * 12)
n = [0]
def make(s, tag, how, attrs):
    n[0] += 1
    p = area + [b'y%s-%s%d' % (stamp, tag, n[0])]
    r = create_file(s, p[-1], path=p, attrs=attrs, mode=how,
                    verifier=b'12345678')
    if r.status != NFS4_OK:
        t('create ' + p[-1].decode(), r.status, NFS4_OK)
        return None, None
    return r.resarray[-1].object, r.resarray[-2].stateid
def setattr(s, fh, attrs):
    return s.compound([op.putfh(fh), op.setattr(ZERO, attrs)]).status
def look(what, fh):
    r = root.compound([op.putfh(fh), op.getattr(
        nfs4lib.list2bitmap([FATTR4_MODE, FATTR4_ACL]))])
    if r.status != NFS4_OK:
        print('       %s: GETATTR %s' % (what, nfsstat4.get(r.status)))
        return
    a = r.resarray[-1].obj_attributes
    whos = [e.who.decode() for e in a.get(FATTR4_ACL, [])]
    print('       %s: mode %04o, OWNER_RIGHTS@ %d, group 3000 %d, who %s' % (
          what, a.get(FATTR4_MODE, 0o7777), whos.count('OWNER_RIGHTS@'),
          whos.count('3000'), ' '.join(whos)))
    sys.stdout.flush()
MODE = lambda m: {FATTR4_MODE: m}

print('# 1. EXCLUSIVE4_1 with a mode, then the SETATTR')
fh, sid = make(m1, b'a', EXCLUSIVE4_1, MODE(0o644))
if fh:
    look('as created', fh)
    t('1 SETATTR mode after EXCLUSIVE4_1', setattr(m1, fh, MODE(0o600)),
      NFS4ERR_PERM)
    close_file(m1, fh, sid)

print('# 2. EXCLUSIVE4 in a session, the SETATTR from another client first')
fh, sid = make(m1, b'b', EXCLUSIVE4, {})
if fh:
    look('as created', fh)
    t('2 SETATTR mode from the other client, same user',
      setattr(m1b, fh, MODE(0o640)), LATER)
    t('2 SETATTR mode from the client of the OPEN, s6.4.3 case 4',
      setattr(m1, fh, MODE(0o640)), NFS4_OK)
    look('after it', fh)
    t('2 a second SETATTR mode', setattr(m1, fh, MODE(0o600)), LATER)
    close_file(m1, fh, sid)
print('unexpected: %d' % fails)
