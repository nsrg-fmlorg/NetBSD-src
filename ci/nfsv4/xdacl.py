#!/usr/bin/env python3
"""The xdacl attribute and what the acl and the dacl do next to it: an
attribute that carries the ACEs of OWNER_RIGHTS@
(draft-ietf-nfsv4-acls-update-06 8.4.3), which the other two leave out
and keep.  It is of no RFC; see sys/fs/nfsv4/nfsv4_proto.h.

From pynfs's nfs4.1 directory, with "ssh netbsd" reaching the server:
    xdacl.py BASE [NUMBER]
BASE is a directory on ZFS, as a path from the server's root, that root
may write; NUMBER is the attribute's, 95 unless given.

The server has two switches, and all four settings are gone through:
    a  vfs.nfsv4.xdacl              the xdacl is served
    b  vfs.generic.acl_nfs4_extwho  the acl and the dacl carry
                                    OWNER_RIGHTS@ too, as RFC 8881 reads
A client here plays the old ones by what it does with the acl and the
dacl: copies them back as read, adds to them, takes from them, or drops
the ACEs whose who it does not know.  What the object's ACL is afterwards
is read as root through the xdacl with a turned on for the reading, and
at the main points by getfacl on the server as well.  The lines are the
measurement; the exit status is 0.
"""
import os, subprocess, sys
import nfs_ops, nfs4client, nfs4lib
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from rpc.security import AuthSys
from server41tests.environment import create_file, close_file, use_obj
op = nfs_ops.NFS4ops()

base = sys.argv[1].strip('/').encode().split(b'/')
XDACL = int(sys.argv[2]) if len(sys.argv) > 2 else 95
# An nfsacl41 as the dacl is, RFC 8881 s6.4.3.2.
nfs4lib.bitnum2packer[XDACL] = 'pack_fattr4_dacl'
nfs4lib.bitnum2unpacker[XDACL] = 'unpack_fattr4_dacl'
stamp = b'%d' % os.getpid()
GETFACL = '/var/tmp/aclu/getfacl'
fails = 0

def name(st):
    return nfsstat4.get(st, st) if isinstance(st, int) else st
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
cur = {}
def sysctl(k, v):
    if cur.get(k) != v:
        rc, out = srv('sysctl -w %s=%d' % (k, v))
        if rc != 0:
            print('FAILED sysctl %s=%d: %s' % (k, v, out))
        cur[k] = v
def switches(a, b):
    sysctl('vfs.nfsv4.xdacl', a)
    sysctl('vfs.generic.acl_nfs4_extwho', b)

def session(tag, uid, gid, gids):
    c = nfs4client.NFS4Client(b'127.0.0.1', 2049, 1)
    c.set_cred(AuthSys().init_cred(uid=uid, gid=gid, name=b'x', gids=gids))
    return c.new_client_session(b'xdacl-' + tag + stamp)
root = session(b'root', 0, 0, [])
m1 = session(b'm1', 2001, 100, [3000, 3001])
# m2: a member that an ACE of the area gives WRITE_ACL in so many words.
m2 = session(b'm2', 2002, 100, [3000])
ZERO = stateid4(0, b'\0' * 12)

ALLOW, DENY = ACE4_ACCESS_ALLOWED_ACE_TYPE, ACE4_ACCESS_DENIED_ACE_TYPE
FD = ACE4_FILE_INHERIT_ACE | ACE4_DIRECTORY_INHERIT_ACE
RD = ACE4_READ_DATA | ACE4_READ_ATTRIBUTES | ACE4_READ_ACL | ACE4_SYNCHRONIZE
def ace(who, mask=RD, flag=0, typ=ALLOW):
    return nfsace4(typ, flag, mask, who)
def key(e, noinh=False):
    f = e.flag & ~ACE4_INHERITED_ACE if noinh else e.flag
    return (e.type, f, e.access_mask, e.who)
def keys(l, noinh=False):
    return [key(e, noinh) for e in l]
def ext(e):
    return e.who == b'OWNER_RIGHTS@'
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
    r = root.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap([FATTR4_DACL]))])
    return r.resarray[-1].obj_attributes[FATTR4_DACL].na41_flag
def val(attr, aces, flag=0):
    return aces if attr == FATTR4_ACL else nfsacl41(flag, aces)
def put(s, fh, attr, aces, flag=0):
    return s.compound([op.putfh(fh), op.setattr(ZERO, {attr: val(attr, aces, flag)})]).status
def truth(fh):
    """All of the ACL, whatever the switches are."""
    a = cur.get('vfs.nfsv4.xdacl')
    sysctl('vfs.nfsv4.xdacl', 1)
    v = get(root, fh, XDACL)
    sysctl('vfs.nfsv4.xdacl', a)
    return v
def store(fh, aces, flag=0):
    a = cur.get('vfs.nfsv4.xdacl')
    sysctl('vfs.nfsv4.xdacl', 1)
    st = put(root, fh, XDACL, aces, flag)
    sysctl('vfs.nfsv4.xdacl', a)
    if st != NFS4_OK:
        t('store an ACL through the xdacl', st, NFS4_OK)
def getfacl(path):
    rc, out = srv('%s -q /%s' % (GETFACL, b'/'.join(path).decode()))
    for l in out.splitlines():
        print('         | ' + l.strip())

def keep(old, new):
    """What setting new through the acl or the dacl makes of old: each ACE
    that was not shown goes after as many of the others as it had before
    it.  Written apart from the kernel's acl_nfs4_keep_extwho()."""
    at = {}
    k = 0
    for e in old:
        if ext(e):
            at.setdefault(min(k, len(new)), []).append(e)
        else:
            k += 1
    out = []
    for i in range(len(new) + 1):
        out += at.get(i, [])
        if i < len(new):
            out.append(new[i])
    return out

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

def old_mouths(d, a, b):
    """What a client of the acl and of the dacl sees and leaves behind."""
    for mn, attr in MOUTHS:
        noinh = attr == FATTR4_ACL
        for sn, S in SHAPES:
            w = '%s, OWNER_RIGHTS@ %s' % (mn, sn)
            vis = S if b else [e for e in S if not ext(e)]
            p, fh, sid = newfile(d)
            close_file(root, fh, sid)
            store(fh, S)
            g = get(root, fh, attr)
            t('%s: read %s' % (w, show(g)), keys(g) if isinstance(g, list) else g,
              keys(vis))
            if not isinstance(g, list):
                continue
            # 1. written back as read
            t('%s: written back as read' % w, put(root, fh, attr, g), NFS4_OK)
            v = truth(fh)
            t('%s: the ACL afterwards %s' % (w, show(v)), keys(v), keys(S))
            if sn == 'between':
                getfacl(p)
                t('%s: aclflag4 afterwards (the acl sets ACL4_PROTECTED, '
                  's6.4.3.2)' % w, flags(fh), ACL4_PROTECTED if noinh else 0)
            # 2. an ACE added in front, and one at the end
            for what, N in (('one ACE added in front', [X] + g),
                            ('one ACE added at the end', g + [X]),
                            ('the last ACE taken out', g[:-1]),
                            ('all but the first taken out', g[:1])):
                store(fh, S)
                st = put(root, fh, attr, N)
                v = truth(fh)
                t('%s: %s, SETATTR' % (w, what), st, NFS4_OK)
                t('%s: %s, the ACL afterwards %s' % (w, what, show(v)), keys(v),
                  keys(N if b else keep(S, N)))
            # 3. an ACL of no ACEs, which takes the ACL away and leaves
            # the mode's (draft-ietf-nfsv4-acls-update-06 5.2); what the
            # attribute does not show stays, as for any ACL set through it
            store(fh, S)
            st = put(root, fh, attr, [])
            v = truth(fh)
            t('%s: an ACL of no ACEs, SETATTR' % w, st, NFS4_OK)
            t('%s: an ACL of no ACEs, the ACL afterwards %s' % (w, show(v)),
              [e.who for e in v if e.who not in
               (b'OWNER@', b'GROUP@', b'EVERYONE@')],
              [[] if b else [e.who for e in S if ext(e)]])
            # 4. a client that drops the who it does not know (Samba's way)
            store(fh, S)
            g = get(root, fh, attr)
            N = [e for e in g if not e.who.endswith(b'@') or
                 e.who in (b'OWNER@', b'GROUP@', b'EVERYONE@')]
            st = put(root, fh, attr, N)
            v = truth(fh)
            t('%s: a client that drops unknown who, SETATTR' % w, st, NFS4_OK)
            t('%s: a client that drops unknown who, the ACL afterwards %s' %
              (w, show(v)), keys(v), keys(N if b else S))
            # 5. OWNER_RIGHTS@ written through the old attribute
            store(fh, [A, B, C])
            st = put(root, fh, attr, [E, A, B, C])
            v = truth(fh)
            t('%s: OWNER_RIGHTS@ written through it' % w, st,
              NFS4_OK if b else NFS4ERR_BADOWNER)
            t('%s: OWNER_RIGHTS@ written through it, the ACL afterwards %s' %
              (w, show(v)), keys(v), keys([E, A, B, C] if b else [A, B, C]))
            if sn != 'first':
                continue
            # 6. VERIFY and NVERIFY of what the attribute shows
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
                  NFS4ERR_NOT_SAME)

def new_mouth(d, a, b):
    """The xdacl."""
    r = root.compound(use_obj(d) + [op.getattr(nfs4lib.list2bitmap(
        [FATTR4_SUPPORTED_ATTRS, FATTR4_SUPPATTR_EXCLCREAT]))])
    at = r.resarray[-1].obj_attributes
    sup = nfs4lib.bitmap2list(at[FATTR4_SUPPORTED_ATTRS])
    t('supported_attrs has %d' % XDACL, XDACL in sup, bool(a))
    t('supported_attrs has nothing else past fs_charset_cap',
      [x for x in sup if x > FATTR4_FS_CHARSET_CAP and x != XDACL], [])
    # As the dacl is not: this server gives EXCLUSIVE4_1 the acl alone.
    t('suppattr_exclcreat has %d' % XDACL,
      XDACL in nfs4lib.bitmap2list(at[FATTR4_SUPPATTR_EXCLCREAT]), False)
    p, fh, sid = newfile(d)
    close_file(root, fh, sid)
    S = [A, E, B, C]
    store(fh, S)
    g = get(root, fh, XDACL)
    if not a:
        t('xdacl: GETATTR, as of a number the server does not know', g, None)
        st = put(root, fh, XDACL, [A, B, C])
        t('xdacl: SETATTR, as of a number the server does not know', st,
          NFS4ERR_ATTRNOTSUPP)
        v = truth(fh)
        t('xdacl: the ACL afterwards %s' % show(v), keys(v), keys(S))
        fa = {XDACL: nfsacl41(0, S)}
        t('xdacl: VERIFY', root.compound([op.putfh(fh), op.verify(fa)]).status,
          NFS4ERR_ATTRNOTSUPP)
    else:
        t('xdacl: read %s' % show(g), keys(g) if isinstance(g, list) else g, keys(S))
        for what, N in (('OWNER_RIGHTS@ moved to the end', [A, B, C, E]),
                        ('OWNER_RIGHTS@ taken out', [A, B, C]),
                        ('OWNER_RIGHTS@ put first, a DENY of it after',
                         [E, ace(b'OWNER_RIGHTS@', ACE4_WRITE_ACL, 0, DENY), A, B, C])):
            st = put(root, fh, XDACL, N)
            v = truth(fh)
            t('xdacl: %s, SETATTR' % what, st, NFS4_OK)
            t('xdacl: %s, the ACL afterwards %s' % (what, show(v)), keys(v), keys(N))
        store(fh, S)
        t('xdacl: aclflag4 as given', put(root, fh, XDACL, S, ACL4_AUTO_INHERIT) or
          flags(fh), ACL4_AUTO_INHERIT)
        put(root, fh, XDACL, S, 0)
        fa = {XDACL: nfsacl41(0, S)}
        t('xdacl: VERIFY of the whole ACL',
          root.compound([op.putfh(fh), op.verify(fa)]).status, NFS4_OK)
        t('xdacl: NVERIFY of the whole ACL',
          root.compound([op.putfh(fh), op.nverify(fa)]).status, NFS4ERR_SAME)
        fa = {XDACL: nfsacl41(0, [A, B, C])}
        t('xdacl: VERIFY of the ACL without OWNER_RIGHTS@',
          root.compound([op.putfh(fh), op.verify(fa)]).status, NFS4ERR_NOT_SAME)
        t('xdacl: an AUDIT ACE', put(root, fh, XDACL,
          [ace(b'OWNER@', ACE4_READ_DATA, ACE4_SUCCESSFUL_ACCESS_ACE_FLAG,
           ACE4_SYSTEM_AUDIT_ACE_TYPE)]), NFS4ERR_ATTRNOTSUPP)
    # One request, one attribute; RFC 8881 s6.4.1 of the acl with the dacl.
    for mn, attr in MOUTHS:
        st = root.compound([op.putfh(fh), op.setattr(ZERO,
            {attr: val(attr, [A, B, C]), XDACL: nfsacl41(0, [A, B, C])})]).status
        t('xdacl with the %s in one SETATTR' % mn, st, NFS4ERR_ATTRNOTSUPP)
    v = truth(fh)
    t('xdacl with another: the ACL afterwards %s' % show(v), keys(v), keys(S))
    # READDIR
    r = root.compound(use_obj(d) + [op.readdir(0, b'\0' * 8, 8192, 32768,
        nfs4lib.list2bitmap([XDACL, FATTR4_RDATTR_ERROR]))])
    if r.status != NFS4_OK:
        t('READDIR asking for the xdacl', r.status, NFS4_OK)
    else:
        got = [XDACL in e.attrs for e in r.resarray[-1].reply.entries]
        t('READDIR: the xdacl in each of %d entries' % len(got),
          got and all(got) if a else any(got), bool(a))
    # The mode is of the whole ACL, RFC 8881 s6.3.2 by the server's reading.
    W = ace(b'OWNER_RIGHTS@', ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_APPEND_DATA |
            ACE4_EXECUTE | ACE4_READ_ACL)
    store(fh, [W, C])
    r = root.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap(
        [FATTR4_MODE, FATTR4_ACL]))])
    at = r.resarray[-1].obj_attributes
    print('note   OWNER_RIGHTS@ with rwx and EVERYONE@ with none: mode %04o, '
          'the acl shows %s' % (at[FATTR4_MODE], show(at[FATTR4_ACL])))

def created(d, a, b, given):
    """A CREATE or OPEN that gives an ACL, where OWNER_RIGHTS@ is inherited
    (area) and where it is not (plain), by a member and by root; given is
    vfs.nfsv4.create_acl_asgiven."""
    area, plain = d + [b'area'], d + [b'plain']
    N = [OWN, A]
    for who, s in (('a member', m1), ('a member with WRITE_ACL', m2),
                   ('root', root)):
        for where, dd, inh in (('OWNER_RIGHTS@ inherited', area, True),
                               ('none inherited', plain, False)):
            for mn, attr in MOUTHS + [('xdacl', XDACL)]:
                for kind in ('OPEN UNCHECKED4', 'OPEN EXCLUSIVE4_1', 'CREATE of a directory'):
                    w = '%s, %s: %s with the %s' % (where, who, kind, mn)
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
                    if attr == XDACL and not a:
                        want = NFS4ERR_ATTRNOTSUPP
                    elif 'EXCL' in kind and attr != FATTR4_ACL:
                        want = NFS4ERR_INVAL  # s18.16.3, suppattr_exclcreat
                    elif inh and not given and s is m1:
                        # Refused: the member holds no WRITE_ACL on what
                        # it made; root and the member an ACE gives it pass.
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
                    # What was inherited is in front, and stays there
                    # under the acl and the dacl unless they carry it.
                    kept = inh and attr != XDACL and not b
                    e0 = ace(b'OWNER_RIGHTS@', ACE4_READ_ACL, FD if isdir else 0)
                    t('%s: the ACL %s' % (w, show(v)), keys(v, True),
                      keys(([e0] if kept else []) + N, True))
    # With only a mode, as it always was.
    for where, dd, inh in (('OWNER_RIGHTS@ inherited', area, True),
                           ('none inherited', plain, False)):
        p, fh, sid = newfile(dd, m1, {FATTR4_MODE: 0o640})
        t('%s, a member: OPEN with a mode' % where, sid if fh is None else NFS4_OK,
          NFS4_OK)
        if fh is not None:
            close_file(m1, fh, sid)
            v = truth(fh)
            t('%s, a member: OPEN with a mode, OWNER_RIGHTS@ in the ACL %s' %
              (where, show(v)), any(ext(e) for e in v), inh)

def exclusive(d, a, b, given):
    """The SETATTR after an EXCLUSIVE4 create, RFC 8881 s6.4.3, case 4, with
    vfs.nfsv4.excl_inherit set so that the file has the directory's
    OWNER_RIGHTS@."""
    area = d + [b'area']
    N = [OWN, A]
    for mn, attr in MOUTHS + [('xdacl', XDACL)]:
        w = 'after EXCLUSIVE4, the owner: SETATTR of the %s' % mn
        p, fh, sid = newfile(area, m1, {}, EXCLUSIVE4)
        if fh is None:
            t('EXCLUSIVE4 by a member', sid, NFS4_OK)
            continue
        st = put(m1, fh, attr, N)
        if attr == XDACL and not a:
            want = NFS4ERR_ATTRNOTSUPP
        else:
            want = NFS4_OK if given else NFS4ERR_PERM
        t(w, st, want)
        v = truth(fh)
        if st == NFS4_OK:
            t('%s: the ACL %s' % (w, show(v)), keys(v, True),
              keys(([E] if attr != XDACL and not b else []) + N, True))
        else:
            t('%s: OWNER_RIGHTS@ still in the ACL %s' % (w, show(v)),
              any(ext(e) for e in v), True)
        # The one SETATTR let through was that of the ACL, if it was; and
        # without OWNER_RIGHTS@ left the owner may chmod as ever.
        # An OWNER@ ACE that names WRITE_ACL grants it even under
        # OWNER_RIGHTS@ (draft-06 8.4.3 cancels what is implied), so an
        # ACL set here frees the first chmod; the chmod then rewrites
        # that ACE (aclmode=passthrough) and the next one is refused.
        free = st == NFS4_OK and (attr == XDACL or b)
        t('%s, then of the mode' % w, put_mode(m1, fh, 0o640), NFS4_OK)
        t('%s, then of the mode again' % w, put_mode(m1, fh, 0o600),
          NFS4_OK if free else NFS4ERR_PERM)
        close_file(m1, fh, sid)
def put_mode(s, fh, mode):
    return s.compound([op.putfh(fh), op.setattr(ZERO, {FATTR4_MODE: mode})]).status

def mkdirs(d):
    """A place of its own for a setting: plain, and area whose ACL hands
    OWNER_RIGHTS@ and the group's ACE down."""
    switches(1, 0)
    for p in (d, d + [b'area'], d + [b'plain']):
        r = root.compound(use_obj(p[:-1]) + [op.create(createtype4(NF4DIR), p[-1],
            {FATTR4_MODE: 0o777})])
        if r.status != NFS4_OK:
            t('mkdir %s' % p[-1].decode(), r.status, NFS4_OK)
    # The group: everything but WRITE_ACL and WRITE_OWNER.  The owner's
    # ACE is the directory's alone; handed down, it would give the owner
    # of each file WRITE_ACL in so many words.
    G = ace(b'3000', 0x1f01ff & ~(ACE4_WRITE_ACL | ACE4_WRITE_OWNER),
            FD | ACE4_IDENTIFIER_GROUP)
    full = ace(b'OWNER@', 0x1f01ff)
    Ei = ace(b'OWNER_RIGHTS@', ACE4_READ_ACL, FD)
    W2 = ace(b'2002', ACE4_WRITE_ACL, FD)
    store(fh_of(d + [b'area']), [Ei, W2, G, full])
    store(fh_of(d + [b'plain']), [W2, G, full])

rc, out = srv('uname -v | cut -c1-60; sysctl vfs.nfsv4.xdacl vfs.nfsv4.xdacl_attr '
              'vfs.generic.acl_nfs4_extwho vfs.nfsv4.create_acl_asgiven '
              'vfs.nfsv4.excl_inherit')
print(out)
sysctl('vfs.nfsv4.xdacl_attr', XDACL)
sysctl('vfs.nfsv4.excl_inherit', 1)
for a, b in ((1, 0), (0, 0), (1, 1), (0, 1)):
    print('##### a=%d (the xdacl is %sserved) b=%d (the acl and the dacl %s '
          'OWNER_RIGHTS@)' % (a, '' if a else 'not ', b,
          'carry' if b else 'leave out'))
    d = base + [b'xd%s-%d%d' % (stamp, a, b)]
    mkdirs(d)
    switches(a, b)
    new_mouth(d + [b'plain'], a, b)
    old_mouths(d + [b'plain'], a, b)
    for given in (0, 1):
        print('### vfs.nfsv4.create_acl_asgiven=%d' % given)
        sysctl('vfs.nfsv4.create_acl_asgiven', given)
        created(d, a, b, given)
        exclusive(d, a, b, given)
    sysctl('vfs.nfsv4.create_acl_asgiven', 0)
    print('--- the area and a file made in it, by getfacl on the server')
    getfacl(d + [b'area'])
sysctl('vfs.nfsv4.xdacl', 0)
sysctl('vfs.generic.acl_nfs4_extwho', 0)
sysctl('vfs.nfsv4.excl_inherit', 0)
sysctl('vfs.nfsv4.xdacl_attr', 95)
print('unexpected: %d' % fails)
