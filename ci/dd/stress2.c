/*
 * stress DIR NPROC SECONDS UID STALLSEC [OPS]
 *
 * OPS is a string of operation numbers to draw from (default all,
 * "012345678"): 0 create, 1-2 rename, 3 unlink, 4 stat, 5 mkdir,
 * 6 directory rename, 7 rmdir, 8 rmdir or rename through "..",
 * 9 open(O_CREAT) through ".." (CREATE | LOCKPARENT | LOCKLEAF).
 *
 * NPROC processes (the odd ones setuid to UID) loop on rename, an
 * overwriting rename, unlink, create, mkdir/rmdir and lookup over
 * DIR/a and its child DIR/a/b, moving entries between the two.  Each
 * process counts finished operations in a shared page and records the
 * operation it is in and when it began.  The parent prints the total
 * every 10 seconds.  If the total does not move for STALLSEC it prints
 * STALL with what each process is doing, runs snap.sh on the worker
 * pids, and keeps watching for 600 more seconds: RESUMED if progress
 * comes back (slow, not stuck), STUCK otherwise (snap.sh again, exit 2,
 * workers left as they are).  At the end it prints the longest single
 * operation per process, which says whether STALLSEC is long enough.
 */
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAXP	32
#define NNAME	12
#define NERR	128

struct shm {
	volatile unsigned long ops[MAXP];
	volatile unsigned long err[MAXP][NERR];
	volatile long maxlat_us[MAXP];
	volatile long start_us[MAXP];	/* 0 when between operations */
	volatile int curop[MAXP];
};

static const char *opname[] = { "create", "rename", "rename", "unlink",
    "stat", "mkdir", "dirrename", "rmdir", "dotdot", "creatdd" };

static long
now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000L + ts.tv_nsec / 1000;
}

static const char *dirs[] = { "a", "a/b" };

static void
pick(char *buf, size_t len, const char *kind)
{
	snprintf(buf, len, "%s/%s%d", dirs[arc4random_uniform(2)], kind,
	    (int)arc4random_uniform(NNAME));
}

static const char *ops = "012345678";

static void
worker(struct shm *s, int me)
{
	char p[64], q[64];
	int r, fd;

	int op;
	long t0, dt;

	for (;;) {
		r = 0;
		op = ops[arc4random_uniform((uint32_t)strlen(ops))] - '0';
		s->curop[me] = op;
		s->start_us[me] = t0 = now_us();
		switch (op) {
		case 0:			/* create */
			pick(p, sizeof p, "f");
			fd = open(p, O_WRONLY | O_CREAT, 0666);
			if (fd == -1)
				r = -1;
			else
				close(fd);
			break;
		case 1:			/* rename, maybe overwriting */
		case 2:
			pick(p, sizeof p, "f");
			pick(q, sizeof q, "f");
			r = rename(p, q);
			break;
		case 3:
			pick(p, sizeof p, "f");
			r = unlink(p);
			break;
		case 4: {		/* lookup */
			struct stat st;
			pick(p, sizeof p, arc4random_uniform(2) ? "f" : "d");
			r = stat(p, &st);
			break;
		}
		case 5:
			pick(p, sizeof p, "d");
			r = mkdir(p, 0777);
			break;
		case 6:			/* directory rename, across a and a/b */
			pick(p, sizeof p, "d");
			pick(q, sizeof q, "d");
			r = rename(p, q);
			break;
		case 7:
			pick(p, sizeof p, "d");
			r = rmdir(p);
			break;
		case 8:			/* removal by ".." (ISDOTDOT) */
			snprintf(p, sizeof p, "a/b/d%d/..",
			    (int)arc4random_uniform(NNAME));
			r = arc4random_uniform(2) ? rmdir(p) : rename(p, "a/zz");
			if (r == -1 && (errno == EINVAL || errno == ENOTEMPTY ||
			    errno == EBUSY || errno == EISDIR))
				r = 0;
			break;
		case 9:			/* open(O_CREAT) of "..": CREATE lookup */
			snprintf(p, sizeof p, "a/b/d%d/..",
			    (int)arc4random_uniform(NNAME));
			fd = open(p, O_RDONLY | O_CREAT, 0666);
			if (fd != -1)
				close(fd);
			r = 0;
			break;
		}
		if (r == -1 && errno != ENOENT && errno != EEXIST &&
		    errno != ENOTEMPTY && errno < NERR)
			s->err[me][errno]++;
		dt = now_us() - t0;
		s->start_us[me] = 0;
		if (dt > s->maxlat_us[me])
			s->maxlat_us[me] = dt;
		s->ops[me]++;
	}
}

int
main(int argc, char **argv)
{
	struct shm *s;
	pid_t pid[MAXP];
	int n, secs, i, e, stall, waited;
	long stillsince = 0;
	char cmd[1024];
	uid_t uid;
	unsigned long tot, last = 0;
	time_t end;

	if (argc != 6 && argc != 7)
		errx(2, "usage: stress DIR NPROC SECONDS UID STALLSEC [OPS]");
	if (argc == 7)
		ops = argv[6];
	if (chdir(argv[1]) == -1)
		err(2, "%s", argv[1]);
	n = atoi(argv[2]);
	secs = atoi(argv[3]);
	uid = (uid_t)atoi(argv[4]);
	stall = atoi(argv[5]);
	if (n < 1 || n > MAXP)
		errx(2, "nproc");
	s = mmap(NULL, sizeof *s, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_SHARED, -1, 0);
	if (s == MAP_FAILED)
		err(2, "mmap");
	memset(s, 0, sizeof *s);
	for (i = 0; i < n; i++) {
		if ((pid[i] = fork()) == 0) {
			if ((i & 1) && setuid(uid) == -1)
				err(2, "setuid");
			worker(s, i);
		}
	}
	end = time(NULL) + secs;
	while (time(NULL) < end) {
		sleep(10);
		for (tot = 0, i = 0; i < n; i++)
			tot += s->ops[i];
		printf("progress %lu\n", tot);
		fflush(stdout);
		if (tot != last) {
			last = tot;
			stillsince = 0;
			continue;
		}
		if (stillsince == 0)
			stillsince = now_us();
		if (now_us() - stillsince < stall * 1000000L)
			continue;
		printf("STALL: total %lu unchanged for %ds\n", tot, stall);
		for (i = 0; i < n; i++)
			printf("  pid %d (%s) ops %lu in %s for %lds\n",
			    (int)pid[i], (i & 1) ? "user" : "root", s->ops[i],
			    s->start_us[i] ? opname[s->curop[i]] : "-",
			    s->start_us[i] ? (now_us() - s->start_us[i]) / 1000000 : 0L);
		fflush(stdout);
		snprintf(cmd, sizeof cmd, "sh /var/tmp/ufsreg/snap.sh");
		for (i = 0; i < n; i++)
			snprintf(cmd + strlen(cmd), sizeof cmd - strlen(cmd),
			    " %d", (int)pid[i]);
		system(cmd);
		for (waited = 0; waited < 600; waited += 10) {
			sleep(10);
			for (tot = 0, i = 0; i < n; i++)
				tot += s->ops[i];
			if (tot != last)
				break;
		}
		if (tot == last) {
			printf("STUCK: still %lu after 600s more\n", tot);
			fflush(stdout);
			system(cmd);
			return 2;
		}
		printf("RESUMED: %lu after %ds more\n", tot, waited + 10);
		last = tot;
		stillsince = 0;
		end += waited + 10 + stall;
	}
	for (i = 0; i < n; i++)
		kill(pid[i], SIGKILL);
	for (i = 0; i < n; i++)
		waitpid(pid[i], NULL, 0);
	for (tot = 0, i = 0; i < n; i++) {
		tot += s->ops[i];
		for (e = 0; e < NERR; e++)
			if (s->err[i][e])
				printf("  proc %d (%s) errno %d %s: %lu\n", i,
				    (i & 1) ? "user" : "root", e, strerror(e),
				    s->err[i][e]);
	}
	for (i = 0; i < n; i++)
		printf("  proc %d longest op %ld ms\n", i, s->maxlat_us[i] / 1000);
	printf("total %lu ops in %d s, %d procs\n", tot, secs, n);
	return 0;
}
