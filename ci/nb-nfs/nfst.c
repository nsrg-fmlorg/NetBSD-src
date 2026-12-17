/*
 * nfst - send single, well-formed RPCs to check that a patched server
 * answers them as intended.  Not a crash reproducer: every request here
 * is one the fixed code is expected to answer or refuse.
 *
 * 2026-12-03, NetBSD/OpenBSD version of the FreeBSD one beside it:
 *   NFST_PROTO=udp|tcp   transport (default tcp)
 *   NFST_PORT=n          skip rpcbind and call that port (for calls that
 *                        come in through a qemu hostfwd)
 *   nlm HOST EXPORT FILE lock|unlock|test CALLER SVID [STATE]
 *                        NLM v4 (v1 with NFST_NLMV1=1) on a file of an export
 *   smnotify HOST NAME STATE     NLM_SM_NOTIFY as statd sends it
 *   statd HOST notify NAME [STATE]
 *   getport HOST udp|tcp PROG VERS
 *   fh HOST EXPORT FILE          print a file's v3 handle in hex; "nlm" takes
 *                                it back as EXPORT "-" and FILE the hex
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <rpc/rpc.h>
#include <rpc/pmap_clnt.h>
#include <rpc/pmap_prot.h>
#include <rpc/pmap_rmt.h>
#include <netdb.h>
#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MOUNTPROG_	100005
#define NFSPROG_	100003
#define NLMPROG_	100021
#define SMPROG_		100024

static struct timeval tmo = { 10, 0 };

struct fh { u_int len; char data[64]; };

static bool_t
xdr_fh(XDR *x, struct fh *f)
{
	char *p = f->data;
	return (xdr_bytes(x, &p, &f->len, 64));
}

/* mount v3 MNT result: status, fh */
struct mntres { u_int status; struct fh fh; };
static bool_t
xdr_mntres(XDR *x, struct mntres *r)
{
	if (!xdr_u_int(x, &r->status))
		return (FALSE);
	if (r->status != 0)
		return (TRUE);
	return (xdr_fh(x, &r->fh));
}
static bool_t
xdr_path(XDR *x, char **p)
{
	return (xdr_string(x, p, 1024));
}

struct dirop { struct fh dir; char *name; };
static bool_t
xdr_dirop(XDR *x, struct dirop *a)
{
	return (xdr_fh(x, &a->dir) && xdr_string(x, &a->name, 255));
}
/* LOOKUP3 result: status, then fh on success (rest ignored) */
static bool_t
xdr_lookres(XDR *x, struct mntres *r)
{
	return (xdr_mntres(x, r));
}

struct rdargs { struct fh dir; int plus; u_int count; };
static bool_t
xdr_rdargs(XDR *x, struct rdargs *a)
{
	u_int64_t cookie = 0;
	char verf[8] = { 0 };
	u_int dircount = a->count;

	if (!xdr_fh(x, &a->dir) || !xdr_u_int64_t(x, &cookie) ||
	    !xdr_opaque(x, verf, 8))
		return (FALSE);
	if (a->plus && !xdr_u_int(x, &dircount))
		return (FALSE);
	return (xdr_u_int(x, &a->count));
}
static bool_t
xdr_status(XDR *x, u_int *st)
{
	return (xdr_u_int(x, st));
}

struct slargs { struct fh dir; char *name; char *target; };
static bool_t
xdr_slargs(XDR *x, struct slargs *a)
{
	u_int t = 1, f = 0, mode = 0777;

	if (!xdr_fh(x, &a->dir) || !xdr_string(x, &a->name, 255))
		return (FALSE);
	/* sattr3: mode set, nothing else */
	if (!xdr_u_int(x, &t) || !xdr_u_int(x, &mode) || !xdr_u_int(x, &f) ||
	    !xdr_u_int(x, &f) || !xdr_u_int(x, &f) || !xdr_u_int(x, &f) ||
	    !xdr_u_int(x, &f))
		return (FALSE);
	return (xdr_string(x, &a->target, 4096));
}

/* nlm_sm_status: string mon_name<1024>; int state; opaque priv[16] */
struct smst { char *name; int state; char priv[16]; };
static bool_t
xdr_smst(XDR *x, struct smst *a)
{
	return (xdr_string(x, &a->name, 1024) && xdr_int(x, &a->state) &&
	    xdr_opaque(x, a->priv, 16));
}

/* sm_inter: sm_name { string mon_name<1024> }; my_id { string my_name; int prog, vers, proc } */
struct myid { char *name; int prog, vers, proc; };
static bool_t
xdr_myid(XDR *x, struct myid *a)
{
	return (xdr_string(x, &a->name, 1024) && xdr_int(x, &a->prog) &&
	    xdr_int(x, &a->vers) && xdr_int(x, &a->proc));
}
struct monarg { char *mon_name; struct myid id; char priv[16]; };
static bool_t
xdr_monid(XDR *x, struct monarg *a)
{
	return (xdr_string(x, &a->mon_name, 1024) && xdr_myid(x, &a->id));
}
static bool_t
xdr_mon(XDR *x, struct monarg *a)
{
	return (xdr_monid(x, a) && xdr_opaque(x, a->priv, 16));
}
struct smres { int res; int state; };
static bool_t
xdr_smres(XDR *x, struct smres *r)
{
	return (xdr_int(x, &r->res) && xdr_int(x, &r->state));
}
struct chge { char *name; int state; };
static bool_t
xdr_chge(XDR *x, struct chge *a)
{
	return (xdr_string(x, &a->name, 1024) && xdr_int(x, &a->state));
}
static bool_t
xdr_smstat(XDR *x, struct smres *r)
{
	return (xdr_int(x, &r->state));
}

struct rpcbq_ { u_int prog, vers; char *netid, *addr, *owner; };
static bool_t
xdr_rpcbq(XDR *x, void *v)
{
	struct rpcbq_ *a = v;
	return (xdr_u_int(x, &a->prog) && xdr_u_int(x, &a->vers) &&
	    xdr_string(x, &a->netid, 64) && xdr_string(x, &a->addr, 256) &&
	    xdr_string(x, &a->owner, 64));
}

/*
 * NLM lock, unlock and test arguments, v1 and v4 (X/Open XNFS and RFC 1813
 * appendix; the layouts are those of rpcsvc/nlm_prot.x):
 *   lock:   cookie, block, exclusive, alock, reclaim, state
 *   unlock: cookie, alock
 *   test:   cookie, exclusive, alock
 *   alock:  caller_name, fh, oh, svid, l_offset, l_len  (32 bit in v1, 64 in v4)
 */
struct nlml { int v1, what; char *caller; struct fh fh; int svid, state, exclusive; };
static bool_t
xdr_nlml(XDR *x, struct nlml *a)
{
	char cookie[4] = "ck1", *cp = cookie, oh[8] = "nfstoh", *op = oh;
	u_int clen = 4, olen = 8, z = 0;
	u_int64_t z64 = 0;
	bool_t f = FALSE, ex = a->exclusive;
	char *fp = a->fh.data;

	if (!xdr_bytes(x, &cp, &clen, 1024))
		return (FALSE);
	if (a->what == 2 && !xdr_bool(x, &f))		/* block */
		return (FALSE);
	if (a->what != 4 && !xdr_bool(x, &ex))
		return (FALSE);
	if (!xdr_string(x, &a->caller, 1024) ||
	    !xdr_bytes(x, &fp, &a->fh.len, 1024) ||
	    !xdr_bytes(x, &op, &olen, 1024) || !xdr_int(x, &a->svid))
		return (FALSE);
	if (a->v1) {
		if (!xdr_u_int(x, &z) || !xdr_u_int(x, &z))
			return (FALSE);
	} else if (!xdr_u_int64_t(x, &z64) || !xdr_u_int64_t(x, &z64))
		return (FALSE);
	if (a->what == 2 && (!xdr_bool(x, &f) || !xdr_int(x, &a->state)))
		return (FALSE);
	return (TRUE);
}
/* result: cookie, stat (the holder after a denied test is left unread) */
struct nlmres { int stat; };
static bool_t
xdr_nlmres(XDR *x, struct nlmres *r)
{
	char *cp = NULL;
	u_int clen = 0;

	if (!xdr_bytes(x, &cp, &clen, 1024))
		return (FALSE);
	free(cp);
	return (xdr_int(x, &r->stat));
}

static const char *
proto(void)
{
	const char *p = getenv("NFST_PROTO");

	return (p != NULL ? p : "tcp");
}

static CLIENT *
cl(const char *host, u_long prog, u_long vers, const char *pr)
{
	CLIENT *c;
	const char *port = getenv("NFST_PORT");

	if (getenv("NFST_PROTO") != NULL && strcmp(pr, "tcp") == 0)
		pr = proto();
	if (port != NULL) {
		struct sockaddr_in sin;
		int s = RPC_ANYSOCK;
		struct timeval w = { 3, 0 };

		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_addr.s_addr = inet_addr(host);
		sin.sin_port = htons(atoi(port));
		if (strcmp(pr, "udp") == 0)
			c = clntudp_create(&sin, prog, vers, w, &s);
		else
			c = clnttcp_create(&sin, prog, vers, &s, 0, 0);
	} else
		c = clnt_create(host, prog, vers, pr);
	if (c == NULL)
		errx(1, "%s", clnt_spcreateerror("clnt_create"));
	return (c);
}

static void
call(CLIENT *c, u_long proc, xdrproc_t xa, void *a, xdrproc_t xr, void *r)
{
	enum clnt_stat st = clnt_call(c, proc, xa, a, xr, r, tmo);

	if (st != RPC_SUCCESS)
		errx(1, "%s", clnt_sperror(c, "clnt_call"));
}

static void
getroot(const char *host, char *export, struct fh *fh)
{
	CLIENT *c = clnt_create(host, MOUNTPROG_, 3, "tcp");
	struct mntres r;

	if (c == NULL)
		errx(1, "%s", clnt_spcreateerror("mountd"));
	memset(&r, 0, sizeof(r));
	c->cl_auth = authunix_create("localhost", 0, 0, 0, NULL);
	call(c, 1, (xdrproc_t)xdr_path, &export, (xdrproc_t)xdr_mntres, &r);
	if (r.status != 0)
		errx(1, "MNT %s: status %u", export, r.status);
	*fh = r.fh;
	clnt_destroy(c);
}

/*
 * PMAPPROC_CALLIT.  pmap_rmtcall() always goes to port 111 of the address;
 * with NFST_PORT the same call is built here and sent to that port instead.
 */
static enum clnt_stat
rmtcall(struct sockaddr_in *sin, u_long prog, u_long vers, u_long proc,
    xdrproc_t xa, char *a, xdrproc_t xr, char *r, struct timeval t, u_long *port)
{
	struct rmtcallargs ca;
	struct rmtcallres cr;
	struct timeval w = { 3, 0 };
	enum clnt_stat cs;
	CLIENT *c;
	int s = RPC_ANYSOCK;

	if (getenv("NFST_PORT") == NULL)
		return (pmap_rmtcall(sin, prog, vers, proc, xa, a, xr, r, t, port));
	sin->sin_port = htons(atoi(getenv("NFST_PORT")));
	if ((c = clntudp_create(sin, PMAPPROG, PMAPVERS, w, &s)) == NULL)
		return (RPC_FAILED);
	ca.prog = prog; ca.vers = vers; ca.proc = proc;
	ca.args_ptr = a; ca.xdr_args = xa;
	cr.port_ptr = port; cr.results_ptr = r; cr.xdr_results = xr;
	cs = clnt_call(c, PMAPPROC_CALLIT, (xdrproc_t)xdr_rmtcall_args, (char *)&ca,
	    (xdrproc_t)xdr_rmtcallres, (char *)&cr, t);
	clnt_destroy(c);
	return (cs);
}

/* the handle of a file in the root of an export, from mountd and nfsd */
static void
lookup(const char *host, char *export, char *name, struct fh *fh)
{
	struct fh root;
	struct dirop d;
	struct mntres lr;
	CLIENT *c;

	getroot(host, export, &root);
	c = clnt_create(host, NFSPROG_, 3, "tcp");
	if (c == NULL)
		errx(1, "%s", clnt_spcreateerror("nfs"));
	c->cl_auth = authunix_create("localhost", 0, 0, 0, NULL);
	d.dir = root; d.name = name;
	memset(&lr, 0, sizeof(lr));
	call(c, 3, (xdrproc_t)xdr_dirop, &d, (xdrproc_t)xdr_lookres, &lr);
	if (lr.status != 0)
		errx(1, "LOOKUP %s: status %u", name, lr.status);
	*fh = lr.fh;
	clnt_destroy(c);
}

int
main(int argc, char **argv)
{
	CLIENT *c;
	struct fh root;
	u_int st = 0;

	if (argc < 3)
		errx(2, "usage");
	if (strcmp(argv[1], "readdir") == 0 && argc >= 7) {
		/* readdir HOST EXPORT DIR UID plus|plain COUNT */
		struct dirop d;
		struct mntres lr;
		struct rdargs ra;
		uid_t uid = atoi(argv[5]);

		getroot(argv[2], argv[3], &root);
		c = cl(argv[2], NFSPROG_, 3, "tcp");
		c->cl_auth = authunix_create("localhost", 0, 0, 0, NULL);
		d.dir = root; d.name = argv[4];
		memset(&lr, 0, sizeof(lr));
		call(c, 3, (xdrproc_t)xdr_dirop, &d, (xdrproc_t)xdr_lookres, &lr);
		if (lr.status != 0)
			errx(1, "LOOKUP %s: status %u", argv[4], lr.status);
		c->cl_auth = authunix_create("localhost", uid, uid, 0, NULL);
		ra.dir = lr.fh; ra.plus = strcmp(argv[6], "plus") == 0;
		ra.count = argc > 7 ? atoi(argv[7]) : 4096;
		call(c, ra.plus ? 17 : 16, (xdrproc_t)xdr_rdargs, &ra,
		    (xdrproc_t)xdr_status, &st);
		printf("%s %s uid %u: nfsstat3 %u\n",
		    ra.plus ? "READDIRPLUS" : "READDIR", argv[4], uid, st);
	} else if (strcmp(argv[1], "symlink") == 0 && argc == 6) {
		/* symlink HOST EXPORT NAME TARGETLEN */
		struct slargs sa;
		size_t len = atoi(argv[5]);

		getroot(argv[2], argv[3], &root);
		c = cl(argv[2], NFSPROG_, 3, "tcp");
		c->cl_auth = authunix_create("localhost", 0, 0, 0, NULL);
		sa.dir = root; sa.name = argv[4];
		sa.target = malloc(len + 1);
		memset(sa.target, 'a', len); sa.target[len] = '\0';
		call(c, 10, (xdrproc_t)xdr_slargs, &sa, (xdrproc_t)xdr_status, &st);
		printf("SYMLINK %s target %zu bytes: nfsstat3 %u\n", argv[4], len, st);
	} else if (strcmp(argv[1], "smnotify") == 0 && argc == 5) {
		/* smnotify HOST NAME STATE : NLM_SM (vers 0) NLM_SM_NOTIFY */
		struct smst a;

		memset(&a, 0, sizeof(a));
		a.name = argv[3]; a.state = atoi(argv[4]);
		c = cl(argv[2], NLMPROG_, 0, "tcp");
		call(c, 1, (xdrproc_t)xdr_smst, &a, (xdrproc_t)xdr_void, NULL);
		printf("NLM_SM_NOTIFY to %s naming %s state %d: sent, replied\n",
		    argv[2], a.name, a.state);
	} else if (strcmp(argv[1], "nlm") == 0 && argc >= 8) {
		/* nlm HOST EXPORT FILE lock|unlock|test CALLER SVID [STATE] */
		struct dirop d;
		struct mntres lr;
		struct nlml a;
		struct nlmres r;
		int v1 = getenv("NFST_NLMV1") != NULL;
		char *port = getenv("NFST_PORT"), *pr = getenv("NFST_PROTO");
		char psave[16], prsave[16];

		(void)port; (void)pr; (void)psave; (void)prsave; (void)d;
		memset(&lr, 0, sizeof(lr));
		if (strcmp(argv[3], "-") == 0) {
			/* FILE is the handle in hex, as "fh" printed it */
			const char *h = argv[4];
			u_int b;

			for (lr.fh.len = 0; h[0] && h[1] && lr.fh.len < 64; h += 2) {
				sscanf(h, "%2x", &b);
				lr.fh.data[lr.fh.len++] = b;
			}
		} else
			lookup(argv[2], argv[3], argv[4], &lr.fh);

		memset(&a, 0, sizeof(a)); memset(&r, 0, sizeof(r));
		a.v1 = v1; a.caller = argv[6]; a.fh = lr.fh; a.svid = atoi(argv[7]);
		a.state = argc > 8 ? atoi(argv[8]) : 1;
		a.exclusive = 1;
		c = cl(argv[2], NLMPROG_, v1 ? 1 : 4, "tcp");
		if (strcmp(argv[5], "lock") == 0) {
			a.what = 2;
			call(c, 2, (xdrproc_t)xdr_nlml, &a, (xdrproc_t)xdr_nlmres, &r);
		} else if (strcmp(argv[5], "unlock") == 0) {
			a.what = 4;
			call(c, 4, (xdrproc_t)xdr_nlml, &a, (xdrproc_t)xdr_nlmres, &r);
		} else if (strcmp(argv[5], "test") == 0) {
			a.what = 1;
			call(c, 1, (xdrproc_t)xdr_nlml, &a, (xdrproc_t)xdr_nlmres, &r);
		} else
			errx(2, "nlm what?");
		printf("NLM%d %s %s as %s.%d: stat %d (0=granted 1=denied 3=blocked 4=grace)\n",
		    v1 ? 1 : 4, argv[5], argv[4], a.caller, a.svid, r.stat);
	} else if (strcmp(argv[1], "statd") == 0 && argc >= 4) {
		/* statd HOST stat|mon|unmon|unmonall|simu|notify [name] */
		struct smres r = { -1, -1 };
		struct monarg m;
		char *name = argc > 4 ? argv[4] : "localhost";

		memset(&m, 0, sizeof(m));
		m.mon_name = name; m.id.name = "localhost";
		m.id.prog = NLMPROG_; m.id.vers = 0; m.id.proc = 1;
		c = cl(argv[2], SMPROG_, 1, "tcp");
		if (strcmp(argv[3], "stat") == 0) {
			call(c, 1, (xdrproc_t)xdr_path, &name, (xdrproc_t)xdr_smres, &r);
			printf("SM_STAT via %s: res %d state %d\n", argv[2], r.res, r.state);
		} else if (strcmp(argv[3], "mon") == 0) {
			call(c, 2, (xdrproc_t)xdr_mon, &m, (xdrproc_t)xdr_smres, &r);
			printf("SM_MON via %s: res %d (0=succ 1=fail) state %d\n", argv[2], r.res, r.state);
		} else if (strcmp(argv[3], "unmon") == 0) {
			call(c, 3, (xdrproc_t)xdr_monid, &m, (xdrproc_t)xdr_smstat, &r);
			printf("SM_UNMON via %s: state %d\n", argv[2], r.state);
		} else if (strcmp(argv[3], "unmonall") == 0) {
			call(c, 4, (xdrproc_t)xdr_myid, &m.id, (xdrproc_t)xdr_smstat, &r);
			printf("SM_UNMON_ALL via %s: state %d\n", argv[2], r.state);
		} else if (strcmp(argv[3], "simu") == 0) {
			call(c, 5, (xdrproc_t)xdr_void, NULL, (xdrproc_t)xdr_void, NULL);
			printf("SM_SIMU_CRASH via %s: replied\n", argv[2]);
		} else if (strcmp(argv[3], "notify") == 0) {
			/* stat_chge { string mon_name; int state } */
			struct chge a;
			a.name = name; a.state = argc > 5 ? atoi(argv[5]) : 3;
			call(c, 6, (xdrproc_t)xdr_chge, &a, (xdrproc_t)xdr_void, NULL);
			printf("SM_NOTIFY via %s naming %s: replied\n", argv[2], name);
		} else
			errx(2, "statd what?");
	} else if (strcmp(argv[1], "getaddr") == 0 && argc == 6) {
		/* getaddr HOST NETID PROG VERS : what rpcbind (v4 GETADDR) tells this caller */
		struct myid q;	/* reuse: xdr below */
		char *ua = NULL, *empty = "";
		u_int prog = atol(argv[4]), vers = atol(argv[5]);
		XDR *dummy = NULL; (void)dummy; (void)q;

		c = cl(argv[2], 100000, 4, argv[3]);
		struct rpcbq { u_int prog, vers; char *netid, *addr, *owner; } rq =
		    { prog, vers, argv[3], empty, empty };
		call(c, 3, (xdrproc_t)xdr_rpcbq, &rq, (xdrproc_t)xdr_wrapstring, &ua);
		printf("GETADDR asked at %s over %s for %u: \"%s\"\n", argv[2], argv[3], prog, ua);
	} else if (strcmp(argv[1], "fh") == 0 && argc == 5) {
		/* fh HOST EXPORT FILE : print the v3 handle in hex */
		struct fh f;
		u_int i;

		lookup(argv[2], argv[3], argv[4], &f);
		for (i = 0; i < f.len; i++)
			printf("%02x", (unsigned char)f.data[i]);
		printf("\n");
	} else if (strcmp(argv[1], "getport") == 0 && argc == 6) {
		/* getport HOST udp|tcp PROG VERS : portmap v2 GETPORT */
		struct sockaddr_in sin;

		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_addr.s_addr = inet_addr(argv[2]);
		printf("GETPORT asked at %s for %s %s over %s: %u\n", argv[2], argv[4], argv[5], argv[3],
		    pmap_getport(&sin, atol(argv[4]), atol(argv[5]),
		    strcmp(argv[3], "udp") == 0 ? IPPROTO_UDP : IPPROTO_TCP));
	} else if (strcmp(argv[1], "callit") == 0 && argc >= 5) {
		/* callit HOST PROG VERS : NULL procedure through rpcbind */
		struct sockaddr_in sin;
		u_long port = 0;
		struct timeval t = { 6, 0 };
		enum clnt_stat cs;

		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_addr.s_addr = inet_addr(argv[2]);
		sin.sin_port = htons(111);
		u_long proc = argc > 5 ? atol(argv[5]) : 0;
		char *name = "localhost";
		struct smres r = { -1, -1 };

		/* SM_STAT (prog 100024 proc 1) takes a name; the others here take nothing */
		if (atol(argv[3]) == SMPROG_ && proc == 1)
			cs = rmtcall(&sin, SMPROG_, atol(argv[4]), proc,
			    (xdrproc_t)xdr_path, (char *)&name, (xdrproc_t)xdr_smres, (char *)&r, t, &port);
		else if (atol(argv[3]) == NLMPROG_ && proc == 1) {
			/* NLM_SM_NOTIFY naming a sysid nobody has */
			struct smst a;
			uint32_t sysid = 0xfffffff0;

			memset(&a, 0, sizeof(a));
			a.name = name; a.state = 1;
			memcpy(a.priv, &sysid, sizeof(sysid));
			cs = rmtcall(&sin, NLMPROG_, atol(argv[4]), proc,
			    (xdrproc_t)xdr_smst, (char *)&a, (xdrproc_t)xdr_void, NULL, t, &port);
		} else
			cs = rmtcall(&sin, atol(argv[3]), atol(argv[4]), proc,
			    (xdrproc_t)xdr_void, NULL, (xdrproc_t)xdr_void, NULL, t, &port);
		printf("CALLIT via %s prog %s vers %s proc %lu: %s (port %lu)\n", argv[2],
		    argv[3], argv[4], proc, clnt_sperrno(cs), port);
	} else
		errx(2, "usage");
	return (0);
}
