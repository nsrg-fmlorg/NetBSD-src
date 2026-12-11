#!/usr/bin/env python3
"""Where an ACE that the acl and the dacl do not show ends up when a client
of those writes an ACL back, and what that does to who may write: measured
against a model of the evaluation, ACE by ACE.

From pynfs's nfs4.1 directory, with "ssh netbsd" reaching the server and
the server answering on 127.0.0.1:2049:
    xorder.py BASE RULE
BASE is a directory on a ZFS dataset with aclinherit=passthrough and
aclmode=passthrough, as a path from the server's root, that root may write.
RULE is the model's: k, an ACE not shown goes after as many of the others
as it had before it; b, one that came before all the others goes first,
one after all of them last, and an ACL with one between two of them may
only be written back as shown, else NFS4ERR_ACCESS and the ACL stays.
The server is set to the bit 0x800 of EXCHGID4_FLAG_SUPP_EXT_WHO, and the
whole ACL is set and read through the dacl of a root client that sets it.

For each case: root sets S through the whole dacl on a directory (or a file),
a file is made in the directory by the creator and ACCESS asked by each of
four users; root, as an old client, then writes N through the dacl (or
the acl), reads the whole result back, and the same is done again.  The model says
what the result and the answers of ACCESS should be; each line compares.
Users: 2000 owns the directory, 2001 makes the file, 2002 is in the group
3000 as well, 2003 is not.
"""
import itertools, os, random, sys
import nfs_ops, nfs4client, nfs4lib
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from rpc.security import AuthSys
from server41tests.environment import create_file, close_file, use_obj
op = nfs_ops.NFS4ops()

import subprocess
base = sys.argv[1].strip('/').encode().split(b'/')
RULE = sys.argv[2] if len(sys.argv) > 2 else 'b'
# The rule of ACL_TYPE_NFS4 on the server itself (setfacl of the release).
LRULE = sys.argv[3] if len(sys.argv) > 3 else 'k'
EXTWHO = 0x800
subprocess.run(['ssh', 'netbsd', 'sysctl -w vfs.nfsv4.exchid_extwho=%d' % EXTWHO],
               capture_output=True)
XDACL = 'whole'
stamp = b'%d' % os.getpid()
ZERO = stateid4(0, b'\0' * 12)

def session(tag, uid, gid, gids, flags=0):
    c = nfs4client.NFS4Client(b'127.0.0.1', 2049, 1)
    c.set_cred(AuthSys().init_cred(uid=uid, gid=gid, name=b'x', gids=gids))
    return c.new_client_session(b'xorder-' + tag + stamp, flags=flags)
G = 3000
USERS = {'p': (2000, [G]), 'c': (2001, [G]), 'm': (2002, [G]), 'o': (2003, [2003])}
root = session(b'root', 0, 0, [])
rootx = session(b'rootx', 0, 0, [], EXTWHO)
S = {k: session(k.encode(), u, g[0], g) for k, (u, g) in USERS.items()}

# The model's ACE: (who, type, mask, inh).  mask 'w' is WRITE_DATA and
# APPEND_DATA, '-' READ_DATA.  inh N none, F file_inherit, I file_inherit
# and inherit_only.
W = ACE4_WRITE_DATA | ACE4_APPEND_DATA
# What G0 gives everyone on the directory, for the creator to make a file:
# all but WRITE_ACL and WRITE_OWNER, as the group's ACE of xdacl.py's area.
GM = 0x1f01ff & ~(ACE4_WRITE_ACL | ACE4_WRITE_OWNER)
EXT = ('CREATOR_OWNER@', 'CREATOR_GROUP@', 'OWNER_RIGHTS@')
def to_ace(a):
    who, t, m, i = a
    flag = {'N': 0, 'F': ACE4_FILE_INHERIT_ACE,
            'I': ACE4_FILE_INHERIT_ACE | ACE4_INHERIT_ONLY_ACE}[i]
    if who == '3000':
        flag |= ACE4_IDENTIFIER_GROUP
    mask = {'w': W, '-': ACE4_READ_DATA, 'g': GM}[m]
    typ = ACE4_ACCESS_ALLOWED_ACE_TYPE if t == 'A' else ACE4_ACCESS_DENIED_ACE_TYPE
    return nfsace4(typ, flag, mask, who.encode())
def from_ace(e):
    i = 'N'
    if e.flag & ACE4_FILE_INHERIT_ACE:
        i = 'I' if e.flag & ACE4_INHERIT_ONLY_ACE else 'F'
    m = e.access_mask & GM
    m = {W: 'w', ACE4_READ_DATA: '-', GM: 'g'}.get(m, hex(m))
    t = 'A' if e.type == ACE4_ACCESS_ALLOWED_ACE_TYPE else 'D'
    return (e.who.decode(), t, m, i)
def fmt(l):
    return '[' + ', '.join('%s:%s:%s%s' % (t, w, m, '' if i == 'N' else '(%s)' % i.lower())
                           for w, t, m, i in l) + ']'
def is_ext(a):
    return a[0] in EXT

def keep(S0, N):
    new, j = [], 0
    for a in S0:
        if is_ext(a):
            new.append(a)
        elif j < len(N):
            new.append(N[j]); j += 1
    return new + N[j:]
def position(S0):
    """head, tail or mid of the ACEs not shown; None if there are none."""
    vis = [k for k, a in enumerate(S0) if not is_ext(a)]
    ext = [k for k, a in enumerate(S0) if is_ext(a)]
    if not ext:
        return None
    if not vis or all(k < vis[0] or k > vis[-1] for k in ext):
        return 'head' if all(k < (vis or [len(S0)])[0] for k in ext) else \
            'tail' if all(k > vis[-1] for k in ext) else 'ends'
    return 'mid'
def keep_b(S0, N):
    """The rule of the decision of 2026-12-11; None for NFS4ERR_ACCESS."""
    vis = [a for a in S0 if not is_ext(a)]
    ext = [a for a in S0 if is_ext(a)]
    if not ext:
        return N
    if not vis:
        return S0 + N
    f = S0.index(vis[0])
    l = len(S0) - 1 - S0[::-1].index(vis[-1])
    if any(is_ext(a) for a in S0[f:l]):
        return list(S0) if N == vis else None
    return S0[:f] + N + S0[l + 1:]
def keep_rule(S0, N):
    return keep(S0, N) if RULE == 'k' else keep_b(S0, N)

# Evaluation of w, first match, as zfs_zaccess_aces_check().  'U': nothing
# decides, which no ACE grants and so is refused.
def member(pr, grp):
    return grp in USERS[pr][1]
def evaluate(acl, owner, isdir):
    out = {}
    for pr in USERS:
        r = 'U'
        for who, t, m, i in acl:
            if m not in ('w', 'g') or (isdir and i == 'I'):
                continue
            if who in ('CREATOR_OWNER@', 'CREATOR_GROUP@'):
                continue
            hit = {'OWNER@': pr == owner, 'OWNER_RIGHTS@': pr == owner,
                   'GROUP@': member(pr, G), 'EVERYONE@': True,
                   '2002': pr == 'm', '2001': pr == 'c',
                   '3000': member(pr, G)}[who]
            if hit:
                r = t
                break
        out[pr] = r
    return out
def inherit(acl):
    ch = []
    for who, t, m, i in acl:
        if i == 'N':
            continue
        who = {'CREATOR_OWNER@': '2001', 'CREATOR_GROUP@': '3000'}.get(who, who)
        ch.append((who, t, m, 'N'))
    return ch

# What the server says.
def fh_of(path):
    r = root.compound(use_obj(path) + [op.getfh()])
    return r.resarray[-1].object if r.status == NFS4_OK else None
def getacl(fh, attr):
    s = root
    if attr == XDACL:
        s, attr = rootx, FATTR4_DACL
    r = s.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap([attr]))])
    if r.status != NFS4_OK:
        return r.status
    v = r.resarray[-1].obj_attributes.get(attr)
    if v is None:
        return None
    return [from_ace(e) for e in (v if attr == FATTR4_ACL else v.na41_aces)]
def setacl(fh, attr, l):
    s = root
    if attr == XDACL:
        s, attr = rootx, FATTR4_DACL
    aces = [to_ace(a) for a in l]
    v = aces if attr == FATTR4_ACL else nfsacl41(0, aces)
    return s.compound([op.putfh(fh), op.setattr(ZERO, {attr: v})]).status
def chown(fh, owner, group):
    return root.compound([op.putfh(fh), op.setattr(ZERO,
        {FATTR4_OWNER: owner, FATTR4_OWNER_GROUP: group})]).status
def access(fh):
    out = {}
    for pr, s in S.items():
        r = s.compound([op.putfh(fh), op.access(ACCESS4_MODIFY)])
        if r.status != NFS4_OK:
            out[pr] = 'E%d' % r.status
        else:
            out[pr] = 'A' if r.resarray[-1].access & ACCESS4_MODIFY else 'D'
    return out
n = [0]
def mkdir(d, name):
    r = root.compound(use_obj(d) + [op.create(createtype4(NF4DIR), name, {FATTR4_MODE: 0o777})])
    return d + [name] if r.status == NFS4_OK else r.status
def mkfile(s, d, tag):
    n[0] += 1
    p = d + [b'%s-%d' % (tag, n[0])]
    r = create_file(s, p[-1], path=p, attrs={}, mode=GUARDED4)
    if r.status != NFS4_OK:
        return r.status
    fh, sid = r.resarray[-1].object, r.resarray[-2].stateid
    close_file(s, fh, sid)
    return fh

counts = {}
def count(k, ok):
    a = counts.setdefault(k, [0, 0])
    a[0] += 1
    a[1] += not ok
def said(what, got, want):
    ok = got == want
    print('  %s %s: got %s, want %s' % ('ok    ' if ok else 'FAILED', what, got, want))
    sys.stdout.flush()
    return ok
def answers(got, want):
    """'U' is wanted as a refusal; told apart in the line."""
    w2 = {k: ('D' if v == 'U' else v) for k, v in want.items()}
    return got == w2

G0 = ('EVERYONE@', 'A', 'g', 'N')
def run_case(top, label, kind, Sx, N, mouth, changed, ids=None):
    """Sx: the ACL set through the xdacl; N: what the old client writes,
    None for 'nothing', the list otherwise ([] for clear)."""
    print('### %s %s (model: %s)' % (label, kind, changed))
    print('  S %s' % fmt(Sx))
    obj_dir = G0 in Sx
    if obj_dir:
        n[0] += 1
        d = mkdir(top, b'c-%d' % n[0])
        fh = fh_of(d) if isinstance(d, list) else None
        if fh is None:
            said('mkdir', d, NFS4_OK)
            count(('set', kind), False)
            return
        chown(fh, b'2000', b'3000')
    else:
        d = top
        fh = mkfile(S['p'], top, b'or')
        if not isinstance(fh, bytes):
            said('the owner makes the file', fh, NFS4_OK)
            count(('set', kind), False)
            return
        chown(fh, b'2000', b'3000')
    st = setacl(fh, XDACL, Sx)
    ok = said('S through the xdacl', st, NFS4_OK)
    got_S = getacl(fh, XDACL)
    ok &= said('read back', fmt(got_S) if isinstance(got_S, list) else got_S, fmt(Sx))
    count(('set', kind), ok)
    if not ok:
        return
    def measure(acl, when):
        if obj_dir:
            child = mkfile(S['c'], d, b'f')
            if not isinstance(child, bytes):
                said('%s: the creator makes a file' % when, child, NFS4_OK)
                return None
            want = evaluate(inherit(acl), 'c', False)
            got = access(child)
        else:
            want = evaluate(acl, 'p', False)
            got = access(fh)
        good = answers(got, want)
        print('  %s %s: ACCESS %s, model %s' % ('ok    ' if good else 'FAILED', when,
              ' '.join('%s=%s' % kv for kv in sorted(got.items())),
              ' '.join('%s=%s' % kv for kv in sorted(want.items()))))
        return good, got, want
    r0 = measure(Sx, 'before')
    if r0 is None:
        count(('before', kind), False); return
    count(('before', kind), r0[0])
    pos = position(Sx)
    vis = [a for a in Sx if not is_ext(a)]
    # An empty one is the ACL the mode makes: as N, it is not as shown.
    refuse = RULE == 'b' and pos == 'mid' and N != vis
    st = setacl(fh, mouth, N)
    ok = said('N through the %s %s' % ({FATTR4_DACL: 'dacl', FATTR4_ACL: 'acl'}[mouth], fmt(N)),
              st, NFS4ERR_ACCESS if refuse else NFS4_OK)
    # What the old client is shown now: the N the server took.  For an
    # empty one, the ACL the mode makes.
    shown = getacl(fh, FATTR4_DACL)
    whole = getacl(fh, XDACL)
    if not ok or not isinstance(shown, list) or not isinstance(whole, list):
        count(('write', kind), False); return
    if refuse:
        ok &= said('refused: the old port shows what it did', fmt(shown), fmt(vis))
        want_whole = list(Sx)
    else:
        if N:
            ok &= said('the old port shows N', fmt(shown), fmt(N))
        want_whole = keep_rule(Sx, shown)
    ok &= said('the whole ACL by rule %s' % RULE, fmt(whole), fmt(want_whole))
    print('  whole %s' % fmt(whole))
    count(('write', kind), ok)
    r1 = measure(want_whole, 'after')
    if r1 is None:
        count(('after', kind), False); return
    count(('after', kind), r1[0])
    moved = r0[1] != r1[1]
    print('  the answers %s' % ('changed' if moved else 'stayed'))
    count(('answers-changed' if moved else 'answers-stayed', kind), True)
    # Against where the ACE would be if it were followed by its content
    # (both ways): what its place did to the answers.
    if ids is not None and not refuse:
        N_ids, extra = ids
        og = r1[1]
        ideals = [evaluate(inherit(ideal(Sx, N_ids, extra, b)), 'c', False)
                  if obj_dir else evaluate(ideal(Sx, N_ids, extra, b), 'p', False)
                  for b in (False, True)]
        moved_by_place = all(og != {k: ('D' if v == 'U' else v) for k, v in i.items()}
                             for i in ideals)
    else:
        moved_by_place = False
    p = pos or 'none'
    count(('place-' + p, 'refused' if refuse else 'moved' if moved_by_place else 'kept'), True)

# The cases.  Model of enum.py: the result differs from both ways of
# following the ACE by its content (changed) or not.
def ideal(S0, N_ids, extra, succ):
    res = [('n', x) for x in N_ids]
    exts = [k for k, a in enumerate(S0) if is_ext(a)]
    for e in (reversed(exts) if succ else exts):
        rng = range(e + 1, len(S0)) if succ else range(e - 1, -1, -1)
        anchor = next((q for q in rng if not is_ext(S0[q]) and q in N_ids), None)
        if anchor is None:
            pos = len(res) if succ else 0
        else:
            pos = [k for k, r in enumerate(res) if r == ('n', anchor)][0] + (0 if succ else 1)
        if succ:
            while pos > 0 and res[pos - 1][0] == 'e':
                pos -= 1
        else:
            while pos < len(res) and res[pos][0] == 'e':
                pos += 1
        res.insert(pos, ('e', e))
    return [S0[x] if k == 'e' or x >= 0 else extra[x] for k, x in res]
def outcome(acl, obj_dir):
    return evaluate(inherit(acl), 'c', False) if obj_dir else evaluate(acl, 'p', False)

def edits(S0, obj_dir, alphabet):
    V = [k for k, a in enumerate(S0) if not is_ext(a)]
    for x in alphabet:
        yield 'prepend', [-1] + V, {-1: x}
        yield 'append', V + [-1], {-1: x}
    for j in range(len(V)):
        if obj_dir and S0[V[j]] == G0:
            continue
        yield 'delete', V[:j] + V[j + 1:], {}
    for p in itertools.permutations(V):
        if list(p) != V:
            yield 'permute', list(p), {}
    yield 'same', list(V), {}

def can_create(acl):
    return evaluate(acl, 'p', True)['c'] == 'A'

def pick(obj_dir, ext_aces, normals, per=2, seed=1):
    rnd = random.Random(seed)
    pool = {}
    for e in ext_aces:
        for vs in itertools.product(normals, repeat=2):
            pre = [G0] if obj_dir else []
            V = pre + list(vs)
            for k in range(len(V) + 1):
                S0 = V[:k] + [e] + V[k:]
                for kind, N_ids, extra in edits(S0, obj_dir, normals):
                    N = [S0[x] if x >= 0 else extra[x] for x in N_ids]
                    got = keep(S0, N)
                    if obj_dir and not (can_create(S0) and can_create(got)):
                        continue
                    og = outcome(got, obj_dir)
                    ch = og != outcome(ideal(S0, N_ids, extra, False), obj_dir) and \
                         og != outcome(ideal(S0, N_ids, extra, True), obj_dir)
                    pos = 'head' if k == 0 else 'tail' if k == len(V) else 'mid'
                    pool.setdefault((e[0] + ':' + e[1], kind, ch), []).append((S0, N, pos, (N_ids, extra)))
    out = []
    for key in sorted(pool):
        l = pool[key]
        rnd.shuffle(l)
        # One of each place where there is one, up to per.
        seen, chosen = set(), []
        for c in l:
            if c[2] not in seen:
                seen.add(c[2]); chosen.append(c)
        out += [(key, c) for c in chosen[:per]]
    return out

DIRN = [(w, t, 'w', i) for w in ('OWNER@', 'GROUP@', 'EVERYONE@', '2002')
        for t in 'AD' for i in 'FI'] + [('EVERYONE@', 'A', '-', 'N')]
FILEN = [(w, t, 'w', 'N') for w in ('OWNER@', 'GROUP@', 'EVERYONE@', '2002')
         for t in 'AD'] + [('EVERYONE@', 'A', '-', 'N')]
CREATORS = [(w, t, 'w', 'I') for w in ('CREATOR_OWNER@', 'CREATOR_GROUP@') for t in 'AD']
ORS = [('OWNER_RIGHTS@', t, 'w', 'N') for t in 'AD']

top = mkdir(base, b'xorder-' + stamp)
if not isinstance(top, list):
    print('FAILED mkdir: %s' % top); sys.exit(0)
setacl(fh_of(top), XDACL, [('EVERYONE@', 'A', 'g', 'F'), ('EVERYONE@', 'A', 'g', 'N')])

# The two examples of the report, with G0 in front for the creator to
# be able to make the file: it is no ACE of the file's.
EX = [
    ('example 1', 'prepend',
     [G0, ('EVERYONE@', 'D', 'w', 'F'), ('CREATOR_OWNER@', 'A', 'w', 'I'), ('EVERYONE@', 'A', 'w', 'F')],
     [('2003', 'A', '-', 'N'), G0, ('EVERYONE@', 'D', 'w', 'F'), ('EVERYONE@', 'A', 'w', 'F')]),
    ('example 2', 'delete',
     [G0, ('OWNER@', 'A', 'w', 'N'), ('CREATOR_OWNER@', 'A', 'w', 'I'), ('EVERYONE@', 'D', 'w', 'F')],
     [G0, ('EVERYONE@', 'D', 'w', 'F')]),
]
for label, kind, Sx, N in EX:
    for mouth in (FATTR4_DACL, FATTR4_ACL):
        run_case(top, label, kind, Sx, N, mouth, 'changed')

for obj_dir, exts, normals in ((True, CREATORS, DIRN), (False, ORS, FILEN)):
    for (key, (S0, N, pos, ids)) in pick(obj_dir, exts, normals):
        e, kind, ch = key
        run_case(top, '%s %s' % (e, pos), kind, S0, N, FATTR4_DACL,
                 'changed' if ch else 'unchanged', ids)
    # Clear: the server puts the ACL of the mode in; the model takes what
    # the old port shows afterwards as N.
    for e in exts:
        for k in (0, 1, 2):
            V = ([G0] if obj_dir else []) + [normals[0], normals[3]]
            S0 = V[:k] + [e] + V[k:]
            run_case(top, '%s k=%d' % (e[0] + ':' + e[1], k), 'clear', S0, [], FATTR4_DACL,
                     'mode ACL')

# On the server itself: the release's setfacl, which sets ACL_TYPE_NFS4,
# on an object whose ACL has the ACE it does not show first, between or
# last.  By LRULE: k, after as many of the others as before; b, as the
# NFS rule above, refused (setfacl fails) between.
def sf_entry(a):
    who, t, m, i = a
    w = {'OWNER@': 'owner@', 'GROUP@': 'group@', 'EVERYONE@': 'everyone@'}.get(
        who, ('group:' if who == '3000' else 'user:') + who)
    return '%s:%s:%s:%s' % (w, {'w': 'wp', '-': 'r', 'g': 'rwpxdDaARWcs'}[m],
                            {'N': '', 'F': 'f', 'I': 'fi'}[i],
                            'allow' if t == 'A' else 'deny')
import subprocess as _sp
def srvl(cmd):
    r = _sp.run(['ssh', 'netbsd', cmd], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr
def local_cases():
    X1 = ('EVERYONE@', 'A', '-', 'N')
    for obj_dir, e, normals in ((False, ORS[0], [('GROUP@', 'A', 'w', 'N'),
                                                   ('EVERYONE@', 'D', 'w', 'N')]),
                                (True, CREATORS[0], [('GROUP@', 'A', 'w', 'F'),
                                                     ('EVERYONE@', 'D', 'w', 'F')])):
        for k, pos in ((0, 'head'), (1, 'mid'), (2, 'tail')):
            S0 = normals[:k] + [e] + normals[k:]
            vis = [a for a in S0 if not is_ext(a)]
            for edit, N, cmd in (
                    ('prepend', [X1] + vis, '-a 0 %s' % sf_entry(X1)),
                    ('append', vis + [X1], '-a %d %s' % (len(vis), sf_entry(X1))),
                    ('delete', vis[1:], '-x 0'),
                    ('same', vis, 'SAME')):
                n[0] += 1
                name = b'l-%d' % n[0]
                if obj_dir:
                    p = mkdir(top, name)
                    fh = fh_of(p) if isinstance(p, list) else None
                else:
                    fh = mkfile(S['p'], top, b'l')
                    p = None
                if not isinstance(fh, bytes):
                    count(('local-set', edit), False); continue
                if p is None:
                    # The name mkfile() made it under.
                    p = top + [b'l-%d' % n[0]]
                setacl(fh, XDACL, S0)
                path = '/' + b'/'.join(p).decode()
                if cmd == 'SAME':
                    cmd = '-M /var/tmp/xorder-same.acl'
                    srvl('/bin/getfacl -q %s > /var/tmp/xorder-same.acl' % path)
                rc, out = srvl('/bin/setfacl %s %s' % (cmd, path))
                whole = getacl(fh, XDACL)
                if LRULE == 'k':
                    want, want_rc = keep(S0, N), 0
                else:
                    w = keep_b(S0, N)
                    want, want_rc = (S0, 1) if w is None else (w, 0)
                ok = said('local %s %s %s: setfacl %s rc' % ('dir' if obj_dir else 'file',
                          pos, edit, cmd), 0 if rc == 0 else 1, want_rc)
                ok &= said('local %s %s %s: the ACL' % ('dir' if obj_dir else 'file', pos, edit),
                           fmt(whole) if isinstance(whole, list) else whole, fmt(want))
                if not ok:
                    print('    %s' % out.strip()[:200])
                count(('local-' + pos, edit), ok)
                count(('local-rc', 'refused' if rc else 'set'), True)
local_cases()

print()
print('what kind cases mismatched')
for k in sorted(counts):
    print('%-16s %-8s %4d %4d' % (k[0], k[1], counts[k][0], counts[k][1]))
bad = sum(v[1] for k, v in counts.items() if not k[0].startswith(('answers', 'place', 'local-rc')))
print('mismatched: %d' % bad)
