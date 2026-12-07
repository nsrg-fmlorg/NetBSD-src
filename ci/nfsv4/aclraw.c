/*
 * The ACL system calls with nothing of acl(3) in between, to say which
 * type is asked for and to see every tag as the kernel gives it.
 *	aclraw get TYPE PATH		print the entries
 *	aclraw copy FROM TO PATH	read as FROM, set as TO, unchanged
 *	aclraw pc PATH			pathconf of the two names
 * TYPE is the number: 4 is ACL_TYPE_NFS4, 5 ACL_TYPE_NFS4X.
 */
#include <sys/types.h>
#include <sys/acl.h>

#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct acl a;
	u_int i;

	memset(&a, 0, sizeof(a));
	a.acl_maxcnt = ACL_MAX_ENTRIES;
	if (argc == 4 && strcmp(argv[1], "get") == 0) {
		if (__acl_get_file(argv[3], atoi(argv[2]), &a) == -1)
			err(1, "get type %s", argv[2]);
		for (i = 0; i < a.acl_cnt; i++)
			printf("%u tag 0x%02x id %d perm 0x%05x type 0x%03x "
			    "flags 0x%02x\n", i, a.acl_entry[i].ae_tag,
			    (int)a.acl_entry[i].ae_id, a.acl_entry[i].ae_perm,
			    a.acl_entry[i].ae_entry_type,
			    a.acl_entry[i].ae_flags);
		return 0;
	}
	if (argc == 5 && strcmp(argv[1], "copy") == 0) {
		if (__acl_get_file(argv[4], atoi(argv[2]), &a) == -1)
			err(1, "get type %s", argv[2]);
		if (__acl_set_file(argv[4], atoi(argv[3]), &a) == -1)
			err(1, "set type %s", argv[3]);
		return 0;
	}
	if (argc == 3 && strcmp(argv[1], "pc") == 0) {
		long v;

		errno = 0;
		v = pathconf(argv[2], _PC_ACL_NFS4);
		printf("_PC_ACL_NFS4 %ld%s%s", v, v == -1 ? " " : "",
		    v == -1 ? strerror(errno) : "");
		errno = 0;
		v = pathconf(argv[2], _PC_ACL_NFS4X);
		printf("  _PC_ACL_NFS4X %ld%s%s\n", v, v == -1 ? " " : "",
		    v == -1 ? strerror(errno) : "");
		return 0;
	}
	errx(2, "usage");
}
