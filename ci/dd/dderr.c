/* dderr: errno of each "." / ".." removal and rename form, one line each */
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void
show(const char *what, int r)
{
	printf("%-36s %s\n", what, r == -1 ? strerror(errno) : "OK");
}

int
main(void)
{
	int fd;

	mkdir("x", 0777); mkdir("x/y", 0777); mkdir("z", 0777);
	show("rmdir(\"x/y/..\")", rmdir("x/y/.."));
	show("rmdir(\"x/y/.\")", rmdir("x/y/."));
	show("rmdir(\"..\") in x/y", (chdir("x/y"), fd = rmdir(".."), chdir("../.."), fd));
	show("unlink(\"x/y/..\")", unlink("x/y/.."));
	show("unlinkat(AT_REMOVEDIR, \"x/y/..\")", unlinkat(AT_FDCWD, "x/y/..", AT_REMOVEDIR));
	show("unlinkat(0, \"x/y/..\")", unlinkat(AT_FDCWD, "x/y/..", 0));
	show("rename(\"x/y/..\", \"w\")", rename("x/y/..", "w"));
	show("rename(\"z\", \"x/y/..\")", rename("z", "x/y/.."));
	show("rename(\"x/y/.\", \"w\")", rename("x/y/.", "w"));
	show("rename(\"z\", \"x/y/.\")", rename("z", "x/y/."));
	fd = open("x/y/..", O_RDONLY | O_CREAT, 0666);
	show("open(\"x/y/..\", O_RDONLY|O_CREAT)", fd); if (fd != -1) close(fd);
	fd = open("x/y/..", O_RDONLY | O_CREAT | O_EXCL, 0666);
	show("open(\"x/y/..\", O_CREAT|O_EXCL)", fd); if (fd != -1) close(fd);
	show("mkdir(\"x/y/..\")", mkdir("x/y/..", 0777));
	show("rmdir(\"/..\")", rmdir("/.."));
	show("rename(\"/..\", \"w\")", rename("/..", "w"));
	{ struct stat st; show("stat(\"x/y/..\")", stat("x/y/..", &st)); }
	show("dirs still there: x/y", access("x/y", F_OK));
	return 0;
}
