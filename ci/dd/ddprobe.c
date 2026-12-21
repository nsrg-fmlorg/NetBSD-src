/* ddprobe DIR: rmdir("DIR/x/y/..") once.  The race-probe kernels pause in
 * lookup_lock_dotdot() for a process of this name, so that a forced
 * unmount can be started inside the gap. */
#include <sys/stat.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	char p[1024];
	struct timespec t0, t1;
	int r;

	if (argc != 2)
		return 2;
	snprintf(p, sizeof(p), "%s/x/y/..", argv[1]);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	r = rmdir(p);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	printf("ddprobe: rmdir(\"%s\") %s after %.1f s\n", p,
	    r == -1 ? strerror(errno) : "OK",
	    (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);
	return 0;
}
