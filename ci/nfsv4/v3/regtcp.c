/*
 * regtcp PORT: register NFS versions 2 and 3 over TCP at PORT with
 * rpcbind.  Windows asks for both and does not mount without both.
 * nfsd(8) here takes UDP only (port 2049 over TCP is the version 4
 * server's) and nfs3tcp hands it TCP without registering, so a client
 * that asks rpcbind for TCP finds nothing.
 */
#include <rpc/rpc.h>
#include <stdio.h>
#include <stdlib.h>

int
main(int argc, char **argv)
{
	struct netconfig *nc;
	struct netbuf *nb;
	char ua[32];
	int p;

	if (argc != 2)
		return 2;
	p = atoi(argv[1]);
	snprintf(ua, sizeof(ua), "0.0.0.0.%d.%d", p >> 8, p & 0xff);
	if ((nc = getnetconfigent("tcp")) == NULL ||
	    (nb = uaddr2taddr(nc, ua)) == NULL ||
	    !rpcb_set(100003, 2, nc, nb) || !rpcb_set(100003, 3, nc, nb)) {
		fprintf(stderr, "regtcp: could not register %s\n", ua);
		return 1;
	}
	printf("registered 100003 v2 and v3 tcp %s\n", ua);
	return 0;
}
