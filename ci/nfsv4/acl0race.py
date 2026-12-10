#!/usr/bin/env python3
"""A chmod that an ACL of no ACEs, set at the same time by another client,
takes back.  draft-ietf-nfsv4-acls-update-06 5.2: the empty ACL is the ACL
the mode makes, so the server reads the mode and sets that ACL.  If the
mode can change between the two, the ACL of the old mode is set and the
file system computes the old mode from it again.

From pynfs's nfs4.1 directory, the server on 127.0.0.1:2049:
    acl0race.py BASE [ROUNDS]
BASE is a directory on ZFS as a path from the server's root.

Client A sets the dacl to no ACEs over and over.  Client B sets the mode
to a new value each round, waits until A has finished the SETATTR that
was under way when B's returned (A's later ones read the new mode), and
reads the mode.  A round where it is not B's is a chmod lost.
"""
import os, sys, threading, time
import nfs_ops, nfs4client, nfs4lib
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from rpc.security import AuthSys
from server41tests.environment import create_file, close_file, use_obj
op = nfs_ops.NFS4ops()

base = sys.argv[1].strip('/').encode().split(b'/')
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
stamp = b'%d' % os.getpid()
ZERO = stateid4(0, b'\0' * 12)

def session(tag):
    c = nfs4client.NFS4Client(b'127.0.0.1', 2049, 1)
    c.set_cred(AuthSys().init_cred(uid=0, gid=0, name=b'x', gids=[]))
    return c.new_client_session(b'acl0race-' + tag + stamp)
a, b = session(b'a'), session(b'b')

p = base + [b'race-' + stamp]
r = create_file(b, p[-1], path=p, attrs={FATTR4_MODE: 0o644}, mode=GUARDED4)
if r.status != NFS4_OK:
    print('FAILED create: %s' % r.status); sys.exit(0)
fh = r.resarray[-1].object
close_file(b, fh, r.resarray[-2].stateid)

def mode():
    r = b.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap([FATTR4_MODE]))])
    return r.resarray[-1].obj_attributes[FATTR4_MODE]
def empty(s):
    return s.compound([op.putfh(fh), op.setattr(ZERO, {FATTR4_DACL: nfsacl41(0, [])})]).status
# The control, one client alone: the modes an empty ACL keeps as they are.
# Only those can tell a chmod lost from what the empty ACL does anyway.
MODES = []
for m in (0o640, 0o604, 0o660, 0o606, 0o620, 0o602, 0o644, 0o600, 0o664, 0o622):
    b.compound([op.putfh(fh), op.setattr(ZERO, {FATTR4_MODE: m})])
    st = empty(b)
    got = mode() & 0o7777
    print('alone: mode %o, then an empty ACL (%s): %o%s' % (m, st, got,
          '' if got == m else '  (not kept, left out)'))
    if got == m:
        MODES.append(m)
if len(MODES) < 2:
    print('FAILED: fewer than two modes an empty ACL keeps'); sys.exit(0)

done = [0]          # SETATTRs of A finished
started = [0]       # SETATTRs of A begun
errs = {}
stop = threading.Event()
def client_a():
    while not stop.is_set():
        started[0] += 1
        st = empty(a)
        if st != NFS4_OK:
            errs[st] = errs.get(st, 0) + 1
        done[0] += 1
th = threading.Thread(target=client_a)
th.start()

lost = berr = 0
t0 = time.time()
for i in range(ROUNDS):
    m = MODES[i % len(MODES)]
    st = b.compound([op.putfh(fh), op.setattr(ZERO, {FATTR4_MODE: m})]).status
    if st != NFS4_OK:
        berr += 1
        continue
    s0 = started[0]
    # The one under way, if any, is the one numbered s0; wait for it.
    while done[0] < s0 and th.is_alive():
        time.sleep(0.0005)
    got = mode() & 0o7777
    if got != m:
        lost += 1
        if lost <= 10:
            print('round %d: set %o, read %o' % (i, m, got))
stop.set()
th.join()
print('rounds %d, SETATTRs of A %d (errors %s), chmods refused %d, '
      'seconds %.0f' % (ROUNDS, done[0], errs, berr, time.time() - t0))
print('chmods lost: %d' % lost)
