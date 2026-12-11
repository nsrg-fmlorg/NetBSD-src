#!/usr/bin/env python3
"""EXCHGID4_FLAG_SUPP_EXT_WHO.  A client that sets the flag at EXCHANGE_ID
gets, in the acl and the dacl, the ACEs of the special identifiers that
RFC 8881 s6.2.1.5 does not list (OWNER_RIGHTS@, CREATOR_OWNER@ and
CREATOR_GROUP@ of draft-ietf-nfsv4-acls-update-06), and sets them as
given.  One that does not, and 4.0 (exid40.py), has them left out, kept
where they were when it sets the ACL, and refused with NFS4ERR_BADOWNER.
The flag is of no RFC; see sys/fs/nfsv4/nfsv4_proto.h.

From pynfs's nfs4.1 directory, with "ssh netbsd" reaching the server:
    exid.py BASE [BIT]
BASE is a directory on ZFS, as a path from the server's root, that root
may write; BIT is the flag's, 0x800 unless given.  The server is set to it
(vfs.nfsv4.exchid_extwho) and back to 0 at the end.

What is gone through, numbered as in the work's notes:
  1  a client with the flag: what it reads, and what it sets, as given
  2  a client without it: left out, kept, refused; and with the switch
     vfs.generic.acl_nfs4_extwho, which shows them to every client
  3  a server that does not know the bit (0, or another bit): the
     EXCHANGE_ID is NFS4ERR_INVAL, and sent again without it the client
     is an old one; and an update of the client ID (UPD_CONFIRMED_REC_A)
  4  exports(5) -extwho=old and -extwho=new, and a line for another host
What the object's ACL is afterwards is read through the dacl by root with
the flag, and at the main points by getfacl on the server as well.  The
lines are the measurement; the last says how many were not as wanted.
"""
import os, subprocess, sys
import nfs_ops, nfs4client, nfs4lib
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from rpc.security import AuthSys
from server41tests.environment import create_file, close_file, use_obj
op = nfs_ops.NFS4ops()

base = sys.argv[1].strip('/').encode().split(b'/')
BIT = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x800
XDACL = 95	# the number the attribute had; nothing now
stamp = b'%d' % os.getpid()
GETFACL = '/var/tmp/aclu/getfacl'
SETFACL = '/var/tmp/aclu/setfacl'
fails = 0

def name(st):
    return nfsstat4.get(st, st) if isinstance(st, int) and \
        not isinstance(st, bool) else st
def t(what, got, want):
    global fails
    # A list of statuses is any of them; a list of ACEs is the one value.
    if not isinstance(want, list) or (want and isinstance(want[0], tuple)) or \
       (not want and isinstance(got, list)):
        want = [want]
    ok = got in want
    print('%s %s: got %s, want %s' % ('ok    ' if ok else 'FAILED', what,
          name(got), [name(w) for w in want]))
    sys.stdout.flush()
    fails += not ok

def srv(cmd):
    r = subprocess.run(['ssh', 'netbsd', cmd], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()
def last(out):
    """The last line, but for what ssh says of the host key."""
    l = [x for x in out.splitlines() if not x.startswith('Warning: Permanently')]
    return l[-1] if l else ''

def srv_script(text):
    """A script run on the server as a file, not through ssh's quoting."""
    import tempfile
    with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as f:
        f.write(text)
    subprocess.run(['scp', '-q', f.name, 'netbsd:/var/tmp/exid-step.sh'])
    os.unlink(f.name)
    return srv('sh /var/tmp/exid-step.sh')
cur = {}
def sysctl(k, v, force=False):
    if cur.get(k) != v or force:
        rc, out = srv('sysctl -w %s=%d' % (k, v))
        if rc != 0:
            print('FAILED sysctl %s=%d: %s' % (k, v, out))
        cur[k] = v

def connect(tag, uid, gid, gids, want, port=2049):
    """A client as the work's clients are: the flag if want, and on
    NFS4ERR_INVAL once more without it (RFC 8178 s4.4.3).  The session,
    the status of the first EXCHANGE_ID, and whether the reply has it."""
    c = nfs4client.NFS4Client(b'127.0.0.1', port, 1)
    c.set_cred(AuthSys().init_cred(uid=uid, gid=gid, name=b'x', gids=gids))
    owner = client_owner4(c.verifier, b'exid-' + tag + stamp)
    sp = state_protect4_a(SP4_NONE)
    res = c.compound([op.exchange_id(owner, BIT if want else 0, sp,
                                     [c.impl_id])])
    first = res.status
    if res.status == NFS4ERR_INVAL and want:
        res = c.compound([op.exchange_id(owner, 0, sp, [c.impl_id])])
    nfs4lib.check(res)
    rec = nfs4client.ClientRecord(res.resarray[0], c, None, sp)
    c.clients[rec.clientid] = rec
    s = rec.create_session()
    s.compound([op.reclaim_complete(FALSE)])
    s.exid_owner, s.exid_c = owner, c
    return s, first, (rec.flags & BIT) != 0

ZERO = stateid4(0, b'\0' * 12)
ALLOW, DENY = ACE4_ACCESS_ALLOWED_ACE_TYPE, ACE4_ACCESS_DENIED_ACE_TYPE
FD = ACE4_FILE_INHERIT_ACE | ACE4_DIRECTORY_INHERIT_ACE
IO = ACE4_INHERIT_ONLY_ACE
RD = ACE4_READ_DATA | ACE4_READ_ATTRIBUTES | ACE4_READ_ACL | ACE4_SYNCHRONIZE
EXT = (b'OWNER_RIGHTS@', b'CREATOR_OWNER@', b'CREATOR_GROUP@')
def ace(who, mask=RD, flag=0, typ=ALLOW):
    return nfsace4(typ, flag, mask, who)
def key(e, noinh=False):
    f = e.flag & ~ACE4_INHERITED_ACE if noinh else e.flag
    return (e.type, f, e.access_mask, e.who)
def keys(l, noinh=False):
    return [key(e, noinh) for e in l]
def ext(e):
    return e.who in EXT
E = ace(b'OWNER_RIGHTS@', ACE4_READ_ACL)
A = ace(b'2003')
B = ace(b'3000', RD | ACE4_WRITE_DATA, ACE4_IDENTIFIER_GROUP)
C = ace(b'EVERYONE@', ACE4_READ_ATTRIBUTES | ACE4_READ_ACL | ACE4_SYNCHRONIZE)
X = ace(b'2002')
OWN = ace(b'OWNER@', RD | ACE4_WRITE_DATA | ACE4_APPEND_DATA | ACE4_WRITE_ACL |
          ACE4_WRITE_ATTRIBUTES)
def show(l):
    if not isinstance(l, list):
        return name(l)
    return '[' + ' '.join('%s%s%s' % (e.who.decode(),
        '+I' if e.flag & ACE4_INHERITED_ACE else '',
        '/D' if e.type == DENY else '') for e in l) + ']'

print('##### the server')
rc, out = srv('uname -v | cut -c1-60; sysctl vfs.nfsv4.exchid_extwho '
              'vfs.generic.acl_nfs4_extwho vfs.nfsv4.create_acl_asgiven '
              'vfs.nfsv4.excl_inherit; sysctl vfs.nfsv4.xdacl 2>&1')
print(out)
t('vfs.nfsv4.xdacl is gone', 'vfs.nfsv4.xdacl =' in out, False)
cur['vfs.nfsv4.exchid_extwho'] = None
sysctl('vfs.nfsv4.exchid_extwho', BIT)

# The clients: root, m1 and m2 (whom an ACE of the area gives WRITE_ACL in
# so many words), each old and new.
root, st, f = connect(b'root', 0, 0, [], False)
t('root without the flag: EXCHANGE_ID', st, NFS4_OK)
t('root without the flag: eir_flags has the bit', f, False)
rootx, st, f = connect(b'rootx', 0, 0, [], True)
t('root with the flag: EXCHANGE_ID', st, NFS4_OK)
t('root with the flag: eir_flags has the bit', f, True)
m1 = connect(b'm1', 2001, 100, [3000, 3001], False)[0]
m1x = connect(b'm1x', 2001, 100, [3000, 3001], True)[0]
m2 = connect(b'm2', 2002, 100, [3000], False)[0]
m2x = connect(b'm2x', 2002, 100, [3000], True)[0]

def fh_of(path, s=None):
    r = (s or root).compound(use_obj(path) + [op.getfh()])
    return r.resarray[-1].object if r.status == NFS4_OK else None
def exists(path):
    return root.compound(use_obj(path)).status
def get(s, fh, attr):
    """The ACEs, the status, or None where the reply has no such attribute."""
    r = s.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap([attr]))])
    if r.status != NFS4_OK:
        return r.status
    v = r.resarray[-1].obj_attributes.get(attr)
    if v is None:
        return None
    return v if attr == FATTR4_ACL else v.na41_aces
def flags(fh):
    r = rootx.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap([FATTR4_DACL]))])
    return r.resarray[-1].obj_attributes[FATTR4_DACL].na41_flag
def val(attr, aces, flag=0):
    return aces if attr == FATTR4_ACL else nfsacl41(flag, aces)
def put(s, fh, attr, aces, flag=0):
    return s.compound([op.putfh(fh), op.setattr(ZERO, {attr: val(attr, aces, flag)})]).status
def truth(fh):
    """All of the ACL: the dacl, read by root with the flag."""
    return get(rootx, fh, FATTR4_DACL)
def store(fh, aces, flag=0):
    st = put(rootx, fh, FATTR4_DACL, aces, flag)
    if st != NFS4_OK:
        t('store an ACL through the dacl with the flag', st, NFS4_OK)
def getfacl(path):
    rc, out = srv('%s -q /%s' % (GETFACL, b'/'.join(path).decode()))
    for l in out.splitlines():
        print('         | ' + l.strip())
    return out

def keep(old, new):
    """What setting new through the acl or the dacl as an old client makes
    of old: an ACE that was not shown and came before all the others goes
    first, one after all of them last; with one between two of them, only
    what is shown may be set (old as it was), and None stands for
    NFS4ERR_ACCESS.  Written apart from the kernel's."""
    vis = [e for e in old if not ext(e)]
    if len(vis) == len(old):
        return new
    if not vis:
        return old + new
    f = old.index(vis[0])
    l = len(old) - 1 - old[::-1].index(vis[-1])
    if any(ext(e) for e in old[f:l]):
        return list(old) if keys(new) == keys(vis) else None
    return old[:f] + new + old[l + 1:]

n = [0]
def newfile(d, s=None, attrs=None, how=GUARDED4, tag=b'f'):
    n[0] += 1
    p = d + [b'%s%s-%d' % (tag, stamp, n[0])]
    r = create_file(s or root, p[-1], path=p,
                    attrs={FATTR4_MODE: 0o664} if attrs is None else attrs,
                    mode=how, verifier=b'12345678')
    if r.status != NFS4_OK:
        return p, None, r.status
    fh, sid = r.resarray[-1].object, r.resarray[-2].stateid
    return p, fh, sid

MOUTHS = [('acl', FATTR4_ACL), ('dacl', FATTR4_DACL)]
SHAPES = [('first', [E, A, B, C]), ('between', [A, E, B, C]), ('last', [A, B, C, E])]

def old_mouths(d, b):
    """2: what an old client of the acl and of the dacl sees and leaves."""
    for mn, attr in MOUTHS:
        noinh = attr == FATTR4_ACL
        for sn, S in SHAPES:
            w = 'old, %s, OWNER_RIGHTS@ %s' % (mn, sn)
            vis = S if b else [e for e in S if not ext(e)]
            p, fh, sid = newfile(d)
            close_file(root, fh, sid)
            store(fh, S)
            g = get(root, fh, attr)
            t('%s: read %s' % (w, show(g)), keys(g) if isinstance(g, list) else g,
              keys(vis))
            if not isinstance(g, list):
                continue
            t('%s: written back as read' % w, put(root, fh, attr, g), NFS4_OK)
            v = truth(fh)
            t('%s: the ACL afterwards %s' % (w, show(v)), keys(v), keys(S))
            if sn == 'between':
                getfacl(p)
                t('%s: aclflag4 afterwards (the acl sets ACL4_PROTECTED, '
                  's6.4.3.2)' % w, flags(fh), ACL4_PROTECTED if noinh else 0)
            for what, N in (('one ACE added in front', [X] + g),
                            ('one ACE added at the end', g + [X]),
                            ('the last ACE taken out', g[:-1]),
                            ('all but the first taken out', g[:1])):
                store(fh, S)
                st = put(root, fh, attr, N)
                v = truth(fh)
                want = N if b else keep(S, N)
                t('%s: %s, SETATTR' % (w, what), st,
                  NFS4ERR_ACCESS if want is None else NFS4_OK)
                t('%s: %s, the ACL afterwards %s' % (w, what, show(v)), keys(v),
                  keys(S if want is None else want))
            store(fh, S)
            st = put(root, fh, attr, [])
            v = truth(fh)
            # The ACL of the mode, as N, is not what is shown.
            t('%s: an ACL of no ACEs, SETATTR' % w, st,
              NFS4ERR_ACCESS if not b and sn == 'between' else NFS4_OK)
            t('%s: an ACL of no ACEs, the ACL afterwards %s' % (w, show(v)),
              [e.who for e in v if e.who not in
               (b'OWNER@', b'GROUP@', b'EVERYONE@')],
              [[] if b else [e.who for e in S if ext(e) or not b and
               sn == 'between' and e.who not in (b'OWNER@', b'GROUP@',
               b'EVERYONE@')]])
            # a client that drops the who it does not know (Samba's way)
            store(fh, S)
            g = get(root, fh, attr)
            N = [e for e in g if not e.who.endswith(b'@') or
                 e.who in (b'OWNER@', b'GROUP@', b'EVERYONE@')]
            st = put(root, fh, attr, N)
            v = truth(fh)
            t('%s: a client that drops unknown who, SETATTR' % w, st, NFS4_OK)
            t('%s: a client that drops unknown who, the ACL afterwards %s' %
              (w, show(v)), keys(v), keys(N if b else S))
            for who in EXT:
                W = ace(who, ACE4_READ_ACL, FD | IO) if who != EXT[0] else E
                store(fh, [A, B, C])
                st = put(root, fh, attr, [W, A, B, C])
                v = truth(fh)
                # CREATOR_* only on a directory (draft-06 8.4.3)
                want = NFS4ERR_BADOWNER if not b else \
                    NFS4_OK if who == EXT[0] else [NFS4ERR_ATTRNOTSUPP, NFS4ERR_INVAL]
                t('%s: %s written through it' % (w, who.decode()), st, want)
                if st != NFS4_OK:
                    t('%s: %s written through it, the ACL afterwards %s' %
                      (w, who.decode(), show(v)), keys(v), keys([A, B, C]))
            if sn != 'first':
                continue
            store(fh, S)
            fa = {attr: val(attr, vis)}
            t('%s: VERIFY of what it shows' % w,
              root.compound([op.putfh(fh), op.verify(fa)]).status, NFS4_OK)
            t('%s: NVERIFY of what it shows' % w,
              root.compound([op.putfh(fh), op.nverify(fa)]).status, NFS4ERR_SAME)
            if not b:
                fa = {attr: val(attr, S)}
                t('%s: VERIFY of the whole ACL' % w,
                  root.compound([op.putfh(fh), op.verify(fa)]).status,
                  [NFS4ERR_NOT_SAME, NFS4ERR_BADOWNER])

def new_mouths(d):
    """1: a client with the flag, through the acl and the dacl."""
    r = rootx.compound(use_obj(d) + [op.getattr(nfs4lib.list2bitmap(
        [FATTR4_SUPPORTED_ATTRS]))])
    sup = nfs4lib.bitmap2list(r.resarray[-1].obj_attributes[FATTR4_SUPPORTED_ATTRS])
    t('new: supported_attrs has nothing past fs_charset_cap (no xdacl)',
      [x for x in sup if x > FATTR4_FS_CHARSET_CAP], [])
    for mn, attr in MOUTHS:
        noinh = attr == FATTR4_ACL
        for sn, S in SHAPES:
            w = 'new, %s, OWNER_RIGHTS@ %s' % (mn, sn)
            p, fh, sid = newfile(d)
            close_file(root, fh, sid)
            store(fh, S)
            g = get(rootx, fh, attr)
            t('%s: read %s' % (w, show(g)), keys(g) if isinstance(g, list) else g,
              keys(S))
            if not isinstance(g, list):
                continue
            t('%s: written back as read' % w, put(rootx, fh, attr, g), NFS4_OK)
            v = truth(fh)
            t('%s: the ACL afterwards %s' % (w, show(v)), keys(v), keys(S))
            for what, N in (('OWNER_RIGHTS@ moved to the end', [A, B, C, E]),
                            ('OWNER_RIGHTS@ taken out', [A, B, C]),
                            ('one ACE added in front', [X] + S),
                            ('OWNER_RIGHTS@ first, a DENY of it after',
                             [E, ace(b'OWNER_RIGHTS@', ACE4_WRITE_ACL, 0, DENY), A, B, C])):
                store(fh, S)
                st = put(rootx, fh, attr, N)
                v = truth(fh)
                t('%s: %s, SETATTR' % (w, what), st, NFS4_OK)
                t('%s: %s, the ACL afterwards %s' % (w, what, show(v)),
                  keys(v), keys(N))
            store(fh, S)
            st = put(rootx, fh, attr, [])
            v = truth(fh)
            t('%s: an ACL of no ACEs takes all of it, the ACL afterwards %s' %
              (w, show(v)), [e.who for e in v if ext(e)], [])
            if sn != 'between':
                continue
            store(fh, S)
            fa = {attr: val(attr, S)}
            t('%s: VERIFY of the whole ACL' % w,
              rootx.compound([op.putfh(fh), op.verify(fa)]).status, NFS4_OK)
            t('%s: NVERIFY of the whole ACL' % w,
              rootx.compound([op.putfh(fh), op.nverify(fa)]).status, NFS4ERR_SAME)
            fa = {attr: val(attr, [A, B, C])}
            t('%s: VERIFY of the ACL without OWNER_RIGHTS@' % w,
              rootx.compound([op.putfh(fh), op.verify(fa)]).status, NFS4ERR_NOT_SAME)
            if not noinh:
                t('%s: aclflag4 as given' % w,
                  put(rootx, fh, attr, S, ACL4_AUTO_INHERIT) or flags(fh),
                  ACL4_AUTO_INHERIT)
                put(rootx, fh, attr, S, 0)
            getfacl(p)
    # CREATOR_OWNER@ and CREATOR_GROUP@ on a directory, inherit-only.
    for mn, attr in MOUTHS:
        n[0] += 1
        p = d + [b'cr%s-%d' % (stamp, n[0])]
        r = rootx.compound(use_obj(d) + [op.create(createtype4(NF4DIR), p[-1],
            {FATTR4_MODE: 0o777}), op.getfh()])
        fh = r.resarray[-1].object if r.status == NFS4_OK else None
        if fh is None:
            t('new: mkdir', r.status, NFS4_OK)
            continue
        N = [ace(b'CREATOR_OWNER@', RD | ACE4_WRITE_DATA, FD | IO),
             ace(b'CREATOR_GROUP@', RD, FD | IO), OWN, C]
        st = put(rootx, fh, attr, N)
        t('new, %s: CREATOR_OWNER@ and CREATOR_GROUP@ on a directory' % mn, st,
          NFS4_OK)
        v = get(rootx, fh, attr)
        t('new, %s: read back %s' % (mn, show(v)),
          keys(v) if isinstance(v, list) else v, keys(N))
        g = get(root, fh, attr)
        t('old, %s: the same directory %s' % (mn, show(g)),
          keys(g) if isinstance(g, list) else g, keys([OWN, C]))
    # READDIR with the acl
    r = rootx.compound(use_obj(d) + [op.readdir(0, b'\0' * 8, 8192, 32768,
        nfs4lib.list2bitmap([FATTR4_ACL, FATTR4_RDATTR_ERROR]))])
    if r.status != NFS4_OK:
        t('new: READDIR asking for the acl', r.status, NFS4_OK)
    else:
        got = [any(ext(e) for e in x.attrs.get(FATTR4_ACL, []))
               for x in r.resarray[-1].reply.entries]
        t('new: READDIR, entries whose acl has a new who', any(got), True)
    # The number the xdacl had is one the server does not know.
    p, fh, sid = newfile(d)
    close_file(root, fh, sid)
    nfs4lib.bitnum2packer[XDACL] = 'pack_fattr4_dacl'
    nfs4lib.bitnum2unpacker[XDACL] = 'unpack_fattr4_dacl'
    t('new: GETATTR of %d, the xdacl that was' % XDACL, get(rootx, fh, XDACL), None)
    t('new: SETATTR of %d' % XDACL, put(rootx, fh, XDACL, [A, B, C]),
      NFS4ERR_ATTRNOTSUPP)
    del nfs4lib.bitnum2packer[XDACL]
    del nfs4lib.bitnum2unpacker[XDACL]

def created(d, b, given):
    """A CREATE or OPEN that gives an ACL, where OWNER_RIGHTS@ is inherited
    (area) and where it is not (plain), by a member and by root, old and
    new; given is vfs.nfsv4.create_acl_asgiven."""
    area, plain = d + [b'area'], d + [b'plain']
    N = [OWN, A]
    for who, s, new in (('a member', m1, False), ('a member', m1x, True),
                        ('a member with WRITE_ACL', m2, False),
                        ('a member with WRITE_ACL', m2x, True),
                        ('root', root, False), ('root', rootx, True)):
        for where, dd, inh in (('OWNER_RIGHTS@ inherited', area, True),
                               ('none inherited', plain, False)):
            for mn, attr in MOUTHS:
                for kind in ('OPEN UNCHECKED4', 'OPEN EXCLUSIVE4_1', 'CREATE of a directory'):
                    w = '%s, %s %s: %s with the %s' % (where, 'new' if new else 'old',
                                                      who, kind, mn)
                    n[0] += 1
                    p = dd + [b'c%s-%d' % (stamp, n[0])]
                    at = {attr: val(attr, N)}
                    if kind.startswith('OPEN'):
                        r = create_file(s, p[-1], path=p, attrs=at,
                            mode=UNCHECKED4 if 'UNCH' in kind else EXCLUSIVE4_1,
                            verifier=b'12345678')
                    else:
                        r = s.compound(use_obj(dd) + [op.create(createtype4(NF4DIR),
                                                             p[-1], at)])
                    isdir = kind.startswith('CREATE')
                    member = s in (m1, m1x)
                    if 'EXCL' in kind and attr != FATTR4_ACL:
                        want = NFS4ERR_INVAL  # s18.16.3, suppattr_exclcreat
                    elif inh and not given and member:
                        want = NFS4ERR_PERM  # RFC 8881 s18.4.3, s18.16.3
                    else:
                        want = NFS4_OK
                    t(w, r.status, want)
                    if r.status != NFS4_OK:
                        t('%s: nothing was made' % w, exists(p), NFS4ERR_NOENT)
                        continue
                    if kind.startswith('OPEN'):
                        close_file(s, r.resarray[-1].object, r.resarray[-2].stateid)
                    fh = fh_of(p)
                    v = truth(fh)
                    kept = inh and not new and not b
                    e0 = ace(b'OWNER_RIGHTS@', ACE4_READ_ACL, FD if isdir else 0)
                    t('%s: the ACL %s' % (w, show(v)), keys(v, True),
                      keys(([e0] if kept else []) + N, True))

def exclusive(d, b, given):
    """The SETATTR after an EXCLUSIVE4 create, RFC 8881 s6.4.3, case 4, with
    vfs.nfsv4.excl_inherit set so that the file has the directory's
    OWNER_RIGHTS@."""
    area = d + [b'area']
    N = [OWN, A]
    for s, new in ((m1, False), (m1x, True)):
        for mn, attr in MOUTHS:
            w = 'after EXCLUSIVE4, the %s owner: SETATTR of the %s' % (
                'new' if new else 'old', mn)
            p, fh, sid = newfile(area, s, {}, EXCLUSIVE4)
            if fh is None:
                t('EXCLUSIVE4 by a member', sid, NFS4_OK)
                continue
            st = put(s, fh, attr, N)
            t(w, st, NFS4_OK if given else NFS4ERR_PERM)
            v = truth(fh)
            if st == NFS4_OK:
                t('%s: the ACL %s' % (w, show(v)), keys(v, True),
                  keys(([E] if not new and not b else []) + N, True))
            else:
                t('%s: OWNER_RIGHTS@ still in the ACL %s' % (w, show(v)),
                  any(ext(e) for e in v), True)
            free = st == NFS4_OK and (new or b)
            t('%s, then of the mode' % w, put_mode(s, fh, 0o640), NFS4_OK)
            t('%s, then of the mode again' % w, put_mode(s, fh, 0o600),
              NFS4_OK if free else NFS4ERR_PERM)
            close_file(s, fh, sid)
def put_mode(s, fh, mode):
    return s.compound([op.putfh(fh), op.setattr(ZERO, {FATTR4_MODE: mode})]).status

def mkdirs(d):
    """A place of its own for a setting: plain, and area whose ACL hands
    OWNER_RIGHTS@ and the group's ACE down."""
    for p in (d, d + [b'area'], d + [b'plain']):
        r = root.compound(use_obj(p[:-1]) + [op.create(createtype4(NF4DIR), p[-1],
            {FATTR4_MODE: 0o777})])
        if r.status != NFS4_OK:
            t('mkdir %s' % p[-1].decode(), r.status, NFS4_OK)
    G = ace(b'3000', 0x1f01ff & ~(ACE4_WRITE_ACL | ACE4_WRITE_OWNER),
            FD | ACE4_IDENTIFIER_GROUP)
    full = ace(b'OWNER@', 0x1f01ff)
    Ei = ace(b'OWNER_RIGHTS@', ACE4_READ_ACL, FD)
    W2 = ace(b'2002', ACE4_WRITE_ACL, FD)
    store(fh_of(d + [b'area']), [Ei, W2, G, full])
    store(fh_of(d + [b'plain']), [W2, G, full])

def unknown_bit():
    """3: a server that does not know the bit."""
    print('##### 3: a server that does not know the bit')
    for v, what in ((0, 'vfs.nfsv4.exchid_extwho=0'),
                    (BIT >> 1, 'another bit (0x%x)' % (BIT >> 1))):
        sysctl('vfs.nfsv4.exchid_extwho', v)
        s, st, f = connect(b'u%d' % v, 0, 0, [], True)
        t('%s: the first EXCHANGE_ID, with the flag' % what, st, NFS4ERR_INVAL)
        t('%s: sent again without it, eir_flags has the bit' % what, f, False)
        d = base + [b'u%s-%d' % (stamp, v)]
        r = rootx.compound(use_obj(d[:-1]) + [op.create(createtype4(NF4DIR), d[-1],
            {FATTR4_MODE: 0o777})])
        p, fh, sid = newfile(d)
        close_file(root, fh, sid)
        S = [A, E, B, C]
        store(fh, S)
        for mn, attr in MOUTHS:
            g = get(s, fh, attr)
            t('%s, %s: an old client, reads %s' % (what, mn, show(g)),
              keys(g) if isinstance(g, list) else g, keys([A, B, C]))
            t('%s, %s: written back' % (what, mn), put(s, fh, attr, g), NFS4_OK)
            t('%s, %s: OWNER_RIGHTS@ stays %s' % (what, mn, show(truth(fh))),
              keys(truth(fh)), keys(S))
            t('%s, %s: OWNER_RIGHTS@ written' % (what, mn),
              put(s, fh, attr, [E, A, B, C]), NFS4ERR_BADOWNER)
        # The client ID that said it before keeps what it said.
        g = get(rootx, fh, FATTR4_ACL)
        t('%s: root with the flag from before still reads %s' % (what, show(g)),
          keys(g) if isinstance(g, list) else g, keys(S))
    sysctl('vfs.nfsv4.exchid_extwho', BIT)
    print('##### 3: what the setting takes')
    for v in (3, 0x100, 0x4, 0x80000000, 0x40000000, 0x10000, BIT | (BIT << 1)):
        rc, out = srv('sysctl -w vfs.nfsv4.exchid_extwho=%d' % v)
        t('vfs.nfsv4.exchid_extwho=0x%x refused' % v, rc != 0, True)
        cur['vfs.nfsv4.exchid_extwho'] = None
    sysctl('vfs.nfsv4.exchid_extwho', BIT)
    rc, out = srv('sysctl -n vfs.nfsv4.exchid_extwho')
    t('vfs.nfsv4.exchid_extwho as set', last(out), str(BIT))
    print('##### 3: an update of the client ID, UPD_CONFIRMED_REC_A (s18.35.3)')
    s, st, f = connect(b'upd', 0, 0, [], True)
    d = base + [b'upd%s' % stamp]
    rootx.compound(use_obj(d[:-1]) + [op.create(createtype4(NF4DIR), d[-1],
        {FATTR4_MODE: 0o777})])
    p, fh, sid = newfile(d)
    close_file(root, fh, sid)
    S = [A, E, B, C]
    store(fh, S)
    sp = state_protect4_a(SP4_NONE)
    for fl, want in ((0, False), (BIT, True)):
        res = s.exid_c.compound([op.exchange_id(s.exid_owner,
            EXCHGID4_FLAG_UPD_CONFIRMED_REC_A | fl, sp, [s.exid_c.impl_id])])
        t('update with%s the flag' % ('' if fl else 'out'), res.status, NFS4_OK)
        if res.status != NFS4_OK:
            continue
        rf = res.resarray[0].eir_flags
        t('update with%s the flag: CONFIRMED_R, and the bit' % ('' if fl else 'out'),
          (bool(rf & EXCHGID4_FLAG_CONFIRMED_R), bool(rf & BIT)), (True, want))
        g = get(s, fh, FATTR4_ACL)
        t('update with%s the flag: the acl reads %s' % ('' if fl else 'out', show(g)),
          keys(g) if isinstance(g, list) else g, keys(S if want else [A, B, C]))

def exports():
    """4: -extwho=old and -extwho=new in exports(5), and a line of
    -extwho=new for another host, under which this one is as by its
    flag."""
    print('##### 4: exports(5) -extwho')
    script = '''set -e
export LD_LIBRARY_PATH=/lib
for f in eo en eh; do
	zfs list tank/$f >/dev/null 2>&1 || zfs create -o aclmode=passthrough -o aclinherit=passthrough tank/$f
	chmod 1777 /tank/$f
	echo a > /tank/$f/f%(s)s
	%(sf)s -b /tank/$f/f%(s)s
	%(sf)s -m owner_rights@:c::allow,u:2003:r::allow /tank/$f/f%(s)s
done
cp /etc/exports /etc/exports.exid
cat >> /etc/exports <<EOF
/tank/eo -maproot=root -noresvport -extwho=old
/tank/en -maproot=root -noresvport -extwho=new
/tank/eh -maproot=root -noresvport -extwho=new 10.255.255.1
/tank/eh -maproot=root -noresvport
EOF
kill -HUP $(cat /var/run/mountd.pid)
sleep 2
showmount -e 127.0.0.1 | grep tank/e
''' % {'s': stamp.decode(), 'sf': SETFACL}
    rc, out = srv_script(script)
    print(out)
    t('the exports set up', rc, 0)
    # A word mountd does not take: the line is not exported.
    rc, out = srv_script("""export LD_LIBRARY_PATH=/lib
zfs list tank/eb >/dev/null 2>&1 || zfs create tank/eb
echo '/tank/eb -maproot=root -noresvport -extwho=sideways' >> /etc/exports
kill -HUP $(cat /var/run/mountd.pid); sleep 2
showmount -e 127.0.0.1 | grep -c '^/tank/eb'
grep -v '^/tank/eb' /etc/exports > /etc/exports.t; mv /etc/exports.t /etc/exports
kill -HUP $(cat /var/run/mountd.pid); sleep 2
""")
    t('-extwho=sideways: the line is not exported', last(out), '0')
    for fs, wold, wnew in (('eo', False, False), ('en', True, True),
                           ('eh', False, True)):
        p = [b'tank', fs.encode(), b'f' + stamp]
        for s, new in ((root, False), (rootx, True)):
            want = wnew if new else wold
            fh = fh_of(p, s)
            for mn, attr in MOUTHS:
                w = '/tank/%s, %s client, %s' % (fs, 'new' if new else 'old', mn)
                g = get(s, fh, attr)
                t('%s: OWNER_RIGHTS@ shown (%s)' % (w, show(g)),
                  isinstance(g, list) and any(ext(e) for e in g), want)
                if not isinstance(g, list):
                    continue
                t('%s: written back' % w, put(s, fh, attr, g), NFS4_OK)
                out = getfacl(p)
                t('%s: OWNER_RIGHTS@ on the server afterwards' % w,
                  'owner_rights@' in out, True)
                N = [e for e in g if not ext(e)]
                t('%s: OWNER_RIGHTS@ written' % w,
                  put(s, fh, attr, [E] + N), NFS4_OK if want else NFS4ERR_BADOWNER)
                put(s, fh, attr, N)
                out = getfacl(p)
                t('%s: set without it, on the server' % w, 'owner_rights@' in out,
                  not want)
                srv('%s -m owner_rights@:c::allow /%s' % (SETFACL,
                    b'/'.join(p).decode()))
    rc, out = srv('mv /etc/exports.exid /etc/exports; kill -HUP $(cat /var/run/mountd.pid)')

sysctl('vfs.nfsv4.excl_inherit', 1)
for b in (0, 1):
    print('##### b=%d (vfs.generic.acl_nfs4_extwho: the acl and the dacl %s '
          'the new who to every client)' % (b, 'show' if b else 'do not show'))
    sysctl('vfs.generic.acl_nfs4_extwho', 0)
    d = base + [b'ex%s-%d' % (stamp, b)]
    mkdirs(d)
    sysctl('vfs.generic.acl_nfs4_extwho', b)
    if b == 0:
        new_mouths(d + [b'plain'])
    old_mouths(d + [b'plain'], b)
    for given in (0, 1):
        print('### vfs.nfsv4.create_acl_asgiven=%d' % given)
        sysctl('vfs.nfsv4.create_acl_asgiven', given)
        created(d, b, given)
        exclusive(d, b, given)
    sysctl('vfs.nfsv4.create_acl_asgiven', 0)
    print('--- the area, by getfacl on the server')
    getfacl(d + [b'area'])
sysctl('vfs.generic.acl_nfs4_extwho', 0)
unknown_bit()
exports()
sysctl('vfs.nfsv4.excl_inherit', 0)
sysctl('vfs.nfsv4.exchid_extwho', 0)
print('unexpected: %d' % fails)
