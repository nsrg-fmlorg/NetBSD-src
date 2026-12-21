/* 2026-11-06 raw NFS v2/v3 calls at a rump nfs server.  ./nfsprobe tmpfs|ffs test
 * 2026-12-18: TCP=1 in the environment runs the same calls over TCP
 * (record marking, RFC 5531 11), with an acceptor thread handing each
 * connection to the server as /usr/sbin/nfsd does. */
#include <sys/types.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <nfs/rpcv2.h>
#include <nfs/nfsproto.h>
#include <nfs/nfs.h>
#include <nfs/nfsmount.h>
#include <fs/tmpfs/tmpfs_args.h>
#include <ufs/ufs/ufsmount.h>
#include <err.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef NETMODE
/* 2026-12-18: the same calls at a real kernel's nfsd; the export is /ex. */
#include <sys/socket.h>
#define rump_sys_socket socket
#define rump_sys_bind bind
#define rump_sys_listen listen
#define rump_sys_accept accept
#define rump_sys_connect connect
#define rump_sys_sendto sendto
#define rump_sys_recvfrom recvfrom
#define rump_sys_poll poll
#define rump_sys_read read
#define rump_sys_write write
#define rump_sys_open open
#define rump_sys_close close
#define rump_sys_mkdir mkdir
#define rump_sys_chmod chmod
#define rump_sys_chown chown
#define rump_sys_unlink unlink
#define rump_sys_stat stat
#define rump_sys_lstat lstat
#define rump_sys_getfh getfh
#define rump_sys_pwrite pwrite
#define rump_sys_ftruncate ftruncate
#define rump_sys_clock_gettime clock_gettime
#define rump_sys_clock_settime(a,b) (-1)
#else
#include <rump/rump.h>
#include <rump/rump_syscalls.h>
#include <rump/rumpvfs_if_pub.h>
#endif
#include <dlfcn.h>
#include <dirent.h>
#include <signal.h>
#include <sys/resource.h>

static int cs;			/* client socket */
static struct sockaddr_in sv;
static int tcp, lsock;
static uint8_t rootfh[64]; static size_t rootfhlen;
static uint32_t xid = 0x1000;
static uint32_t cuid = 0, cgid = 0;
static int ngids = 0, flavor = 1;
#define MAXB 200000
static uint32_t b[MAXB/4]; static int n;
static uint32_t r[MAXB/4]; static int rn; /* reply, words */
static int rp;
static void p(uint32_t v){ b[n++]=htonl(v); }
static void p64(uint64_t v){ p(v>>32); p((uint32_t)v); }
static void pop(const void *d, int l){ b[(n+(l+3)/4)-1>=0&&l?(n+(l+3)/4-1):n]=0; memcpy(&b[n],d,l); n+=(l+3)/4; }
static void ps(const char *s){ int l=strlen(s); p(l); pop(s,l); }
static void pfh(const uint8_t *f,size_t l){ p(l); pop(f,l); }
static void phead(uint32_t prog,uint32_t vers,uint32_t proc){
	n=0; p(++xid); p(0); p(2); p(prog); p(vers); p(proc);
	if(flavor==1){ int m=5+ngids; p(1); p(m*4); p(0); p(0); p(cuid); p(cgid); p(ngids); for(int i=0;i<ngids;i++)p(100+i); }
	else { p(flavor); p(0); }
	p(0); p(0);
}
static int rdall(void *bp,int len){ char *q=bp; while(len>0){ struct pollfd pf={cs,POLLIN,0}; if(rump_sys_poll(&pf,1,5000)<=0)return -1; int l=rump_sys_read(cs,q,len); if(l<=0)return -2; q+=l; len-=l;} return 0; }
static int ca_tcp(void){
	uint32_t mk=htonl(0x80000000u|(uint32_t)(n*4)); rn=0;
	if(rump_sys_write(cs,&mk,4)!=4||rump_sys_write(cs,b,n*4)!=n*4){printf("  write: %s\n",strerror(errno));return -2;}
	int tot=0,last=0;
	while(!last){ uint32_t h; int e=rdall(&h,4); if(e==-1){printf("  NO REPLY in 5s\n");return -1;} if(e)return -2;
		h=ntohl(h); last=h>>31; h&=0x7fffffff; if(tot+(int)h>(int)sizeof r)return -2; if(rdall((char*)r+tot,h))return -2; tot+=h; }
	rn=tot/4;
	if(ntohl(r[0])!=xid){ printf("  xid %u, want %u: a reply to an earlier call\n",ntohl(r[0]),xid); }
	if(ntohl(r[2])!=0){ printf("  MSG_DENIED rstat=%u w3=%u w4=%u\n",ntohl(r[2]),ntohl(r[3]),rn>4?ntohl(r[4]):0); return -3;}
	int vl=ntohl(r[4]); rp=5+(vl+3)/4;
	return ntohl(r[rp++]);
}
static int ca(void){ /* send, wait; returns accept_stat or -1 */
	if(tcp) return ca_tcp();
	int i; rn=0; struct pollfd pf={cs,POLLIN,0};
	if(rump_sys_sendto(cs,b,n*4,0,(void*)&sv,sizeof sv)<0){printf("  sendto: %s\n",strerror(errno));return -2;}
	for(i=0;i<1;i++){
		int e=rump_sys_poll(&pf,1,5000);
		if(e<=0){printf("  NO REPLY in 5s\n");return -1;}
		int l=rump_sys_recvfrom(cs,r,sizeof r,0,0,0);
		if(l<0)return -2; rn=l/4; if(ntohl(r[0])!=xid){ printf("  xid %u, want %u: dropped\n",ntohl(r[0]),xid); i--; continue; }
	}
	if(ntohl(r[2])!=0){ printf("  MSG_DENIED rstat=%u w3=%u w4=%u\n",ntohl(r[2]),ntohl(r[3]),rn>4?ntohl(r[4]):0); return -3;}
	int vl=ntohl(r[4]); rp=5+(vl+3)/4;
	int ac=ntohl(r[rp++]);
	return ac;
}
static uint32_t g(void){ return ntohl(r[rp++]); }
static uint64_t g64(void){ uint64_t h=g(); return (h<<32)|g(); }
static void skipattr(void){ rp+=21; }
static void postop(void){ if(g()) skipattr(); }
static void wcc(void){ if(g()) rp+=6; postop(); }
static void status(const char *w,int ac){ if(ac!=0){printf("  %s: accept_stat=%d\n",w,ac);return;} printf("  %s: nfsstat=%u\n",w,ntohl(r[rp])); }
/* v3 helpers */
static int lookup3(const uint8_t *d,size_t dl,const char *nm,uint8_t *fh,size_t *fl){
	phead(100003,3,3); pfh(d,dl); ps(nm); int ac=ca(); if(ac)return -1; int st=g(); if(st)return st;
	*fl=g(); memcpy(fh,&r[rp],*fl); return 0; }
static void sattr_none(void){ p(0);p(0);p(0);p(0);p(0);p(0); }

#ifndef NETMODE
static void *acceptor(void *v){ for(;;){ struct sockaddr_in pa; socklen_t pl=sizeof pa; int ns=rump_sys_accept(lsock,(void*)&pa,&pl); if(ns<0)continue; struct nfsd_args na; memset(&na,0,sizeof na); na.sock=ns; na.name=(void*)&pa; na.namelen=pl; /* as nfsd(8) does: the cache keys on it */ if(rump_sys_nfssvc(NFSSVC_ADDSOCK,&na)<0) printf("  addsock tcp: %s\n",strerror(errno)); } return 0; }
#endif
#ifdef NETMODE
static void srv(const char *fs){
	tcp=getenv("TCP")!=NULL; memset(&sv,0,sizeof sv); sv.sin_family=AF_INET; sv.sin_len=sizeof sv; sv.sin_port=htons(2049); sv.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
	rootfhlen=sizeof rootfh; if(getfh("/ex",rootfh,&rootfhlen)<0) err(1,"getfh");
	cs=socket(AF_INET,tcp?SOCK_STREAM:SOCK_DGRAM,0);
	if(tcp){ int one=1; setsockopt(cs,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one); }
	if(tcp&&connect(cs,(void*)&sv,sizeof sv)<0) err(1,"connect");
	printf("transport %s (kernel nfsd, %s)\n",tcp?"tcp":"udp",fs);
}
#else
static void srv(const char *fs){
	int s; struct sockaddr_in a; struct nfsd_args na; struct mountd_exports_list m; struct export_args ea;
	if(rump_init()) errx(1,"rump_init");
	rump_sys_mkdir("/ex",0777);
	if(!strcmp(fs,"tmpfs")){ struct tmpfs_args t; memset(&t,0,sizeof t); t.ta_version=TMPFS_ARGS_VERSION; t.ta_root_mode=0777;
		if(rump_sys_mount(MOUNT_TMPFS,"/ex",0,&t,sizeof t)<0) err(1,"tmpfs");
	} else { struct ufs_args u; memset(&u,0,sizeof u); if(rump_pub_etfs_register("/dk",getenv("FFSIMG"),RUMP_ETFS_BLK)) err(1,"etfs");
		u.fspec=__UNCONST("/dk"); if(rump_sys_mount(MOUNT_FFS,"/ex",0,&u,sizeof u)<0) err(1,"ffs mount: %d",errno);
		rump_sys_chmod("/ex",0777);
	}
	memset(&ea,0,sizeof ea); ea.ex_flags=MNT_EXPORTED|MNT_EXNORESPORT; ea.ex_root=0; ea.ex_anon.cr_uid=0;
	m.mel_path="/ex"; m.mel_nexports=1; m.mel_exports=&ea;
	if(rump_sys_nfssvc(NFSSVC_SETEXPORTSLIST,&m)<0) err(1,"export");
	tcp=getenv("TCP")!=NULL;
	s=rump_sys_socket(AF_INET,tcp?SOCK_STREAM:SOCK_DGRAM,0); memset(&a,0,sizeof a); a.sin_family=AF_INET;a.sin_len=sizeof a;a.sin_port=htons(2049);a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
	if(rump_sys_bind(s,(void*)&a,sizeof a)<0) err(1,"bind");
	sv=a; memset(&na,0,sizeof na); na.sock=s;
	if(tcp){ pthread_t at; if(rump_sys_listen(s,16)<0) err(1,"listen"); lsock=s; pthread_create(&at,0,acceptor,0); }
	else if(rump_sys_nfssvc(NFSSVC_ADDSOCK,&na)<0) err(1,"addsock");
	rootfhlen=sizeof rootfh; if(rump_sys_getfh("/ex",rootfh,&rootfhlen)<0) err(1,"getfh");
	cs=rump_sys_socket(AF_INET,tcp?SOCK_STREAM:SOCK_DGRAM,0);
	if(tcp&&rump_sys_connect(cs,(void*)&sv,sizeof sv)<0) err(1,"connect");
	printf("transport %s\n",tcp?"tcp":"udp");
}
#endif
#ifndef NETMODE
static void *nfsd(void *v){ struct nfsd_srvargs a; memset(&a,0,sizeof a); rump_sys_nfssvc(NFSSVC_NFSD,&a); return 0; }
#endif
static void mk(const char *pth){ int f=rump_sys_open(pth,O_CREAT|O_RDWR,0666); if(f<0)err(1,"%s",pth); rump_sys_write(f,"hello",5); rump_sys_close(f);}
static int create3(const char *nm,int how,uint64_t v,uint8_t *fh,size_t *fl){
	phead(100003,3,8); pfh(rootfh,rootfhlen); ps(nm); p(how); if(how==2)p64(v); else sattr_none();
	int ac=ca(); if(ac){status("create",ac);return -1;} int st=g(); if(st){printf("  create st=%d\n",st);return st;}
	g(); *fl=g(); memcpy(fh,&r[rp],*fl); return 0; }

int main(int ac,char **av){
	/* Each probe run starts at a fresh xid, so that the server's
	   duplicate request cache cannot answer from an earlier run. */
	xid = ((uint32_t)getpid() << 16) ^ (uint32_t)time(NULL);
	pthread_t t; const char *fs=av[1],*T=av[2]; uint8_t fh[64]; size_t fl; int a;
	setvbuf(stdout,0,_IONBF,0);
	srv(fs);
#ifndef NETMODE
	for(a=0;a<2;a++) pthread_create(&t,0,nfsd,0);
#else
	(void)t;
#endif
	rump_sys_mkdir("/ex/d",0777); mk("/ex/f"); rump_sys_chmod("/ex/f",0666); mk("/ex/d/a"); usleep(200000);
#ifndef NETMODE
	{ Dl_info di; extern int rumpns_nfsrv_link(void); void *h=dlsym(RTLD_DEFAULT,"rumpns_nfsrv_link"); if(h&&dladdr(h,&di)) printf("nfsrv_link in %s\n",di.dli_fname); }
#endif
	printf("[%s %s] rootfh len %zu\n",fs,T,rootfhlen);
#define IS(x) (!strcmp(T,x))
	if(IS("mknod")){ /* non-root VCHR */
		cuid=1000; cgid=1000; phead(100003,3,11); pfh(rootfh,rootfhlen); ps("cdev"); p(3 /*NF3CHR*/); sattr_none(); p(5);p(5);
		a=ca(); status("MKNOD chr uid 1000",a); phead(100003,3,0); a=ca(); printf("  NULL after: %d\n",a);
		lookup3(rootfh,rootfhlen,"f",fh,&fl); printf("  still answers lookup, rn=%d\n",rn);
	}
	if(IS("readdir")){ int cs[]={0,1,8,16,32,64}; int I0=getenv("I")?atoi(getenv("I")):0; for(int i=I0;i<6;i++){ phead(100003,3,16); pfh(rootfh,rootfhlen); p64(0);p64(0);p(cs[i]); a=ca(); printf(" count=%d ",cs[i]); status("READDIR",a); if(a==0&&ntohl(r[rp])==0){g();postop();rp+=2;int e=0;while(g()){e++;rp+=2;int l=g();rp+=(l+3)/4;rp+=2;}printf("   entries=%d eof=%u\n",e,g());}} 
		/* v2 */ for(int c=0;c<33;c+=16){ phead(100003,2,16); uint8_t v2[32]; memset(v2,0,32); memcpy(v2,rootfh,MIN(rootfhlen,32)); pop(v2,32); p(0);p(c); a=ca(); printf(" v2 count=%d ",c); status("READDIR",a);}
		/* bogus cookie and verifier */
		phead(100003,3,16); pfh(rootfh,rootfhlen); p64(12345);p64(0xdeadbeefULL);p(4096); a=ca(); status("READDIR bad cookie/verf",a);
		phead(100003,3,16); pfh(rootfh,rootfhlen); p64(0);p64(0xdeadbeefULL);p(4096); a=ca(); status("READDIR cookie0 bad verf",a);
	}
	if(IS("rdplus")){ int ds[][2]={{0,4096},{4096,0},{0,0},{8,8},{512,100},{512,512},{4096,8192}}; for(int i=0;i<7;i++){ phead(100003,3,17); pfh(rootfh,rootfhlen); p64(0);p64(0);p(ds[i][0]);p(ds[i][1]); a=ca(); printf(" dir=%d max=%d ",ds[i][0],ds[i][1]); status("READDIRPLUS",a); if(a==0&&ntohl(r[rp])==0){g();postop();rp+=2;int e=0;while(g()){e++;rp+=2;int l=g();rp+=(l+3)/4;rp+=2;if(g())rp+=21;if(g()){int k=g();printf("   fhlen=%d\n",k);rp+=(k+3)/4;}}printf("   entries=%d eof=%u\n",e,g());}} }
	if(IS("longname")){ char nm[1100]; for(int l=256;l<=1000;l+=372){ memset(nm,'x',l); nm[l]=0; phead(100003,3,3); pfh(rootfh,rootfhlen); ps(nm); a=ca(); printf(" len=%d ",l); status("LOOKUP",a);} }
	if(IS("write")){ lookup3(rootfh,rootfhlen,"f",fh,&fl); uint32_t v0[2]; char data[16]="0123456789abcde";
		for(int st=0;st<4;st++){ int s2= st==3?7:st; phead(100003,3,7); pfh(fh,fl); p64(0);p(8);p(s2);p(8);pop(data,8); a=ca(); printf(" stable=%d ",s2); status("WRITE",a); if(a==0&&ntohl(r[rp])==0){g();wcc();uint32_t c=g();uint32_t cm=g();printf("   count=%u committed=%u verf=%08x%08x\n",c,cm,ntohl(r[rp]),ntohl(r[rp+1]));v0[0]=r[rp];v0[1]=r[rp+1];}}
		phead(100003,3,21); pfh(fh,fl); p64(0);p(0); a=ca(); status("COMMIT",a); if(a==0){g();wcc();printf("   verf=%08x%08x same=%d\n",ntohl(r[rp]),ntohl(r[rp+1]),!memcmp(&r[rp],v0,8));}
		struct timespec ts; rump_sys_clock_gettime(CLOCK_REALTIME,&ts); ts.tv_sec+=3600; int e=rump_sys_clock_settime(CLOCK_REALTIME,&ts); printf("  clock +1h: %d\n",e);
		phead(100003,3,21); pfh(fh,fl); p64(0);p(0); a=ca(); if(a==0){g();wcc();printf("   after settime verf=%08x%08x same=%d\n",ntohl(r[rp]),ntohl(r[rp+1]),!memcmp(&r[rp],v0,8));}
		uint64_t offs[]={0x7fffffffffffffffULL,0x8000000000000000ULL,0xfffffffffffffff0ULL,0x7ffffffffffffffcULL,0x1000}; for(int i=getenv("I")?atoi(getenv("I")):0;i<5;i++){ phead(100003,3,7); pfh(fh,fl); p64(offs[i]);p(8);p(2);p(8);pop(data,8); a=ca(); printf(" off=%llx ",(unsigned long long)offs[i]); status("WRITE",a);
			phead(100003,3,6); pfh(fh,fl); p64(offs[i]);p(8); a=ca(); status("READ",a);}
		/* count vs data length */ phead(100003,3,7); pfh(fh,fl); p64(0);p(8);p(2);p(4);pop(data,8); a=ca(); status("WRITE count!=len(args 8, data 4)",a); if(a==0&&ntohl(r[rp])==0){g();wcc();{uint32_t c=g();printf("   count=%u\n",c);}}
		static char big[80000]; phead(100003,3,7); pfh(fh,fl); p64(0);p(61000);p(2);p(61000);pop(big,61000); a=ca(); status("WRITE 61000 v3/udp",a);
		phead(100003,3,6); pfh(fh,fl); p64(0);p(70000); a=ca(); status("READ 70000 v3/udp",a); if(a==0&&ntohl(r[rp])==0){g();postop();printf("   count=%u\n",g());}
	}
	if(IS("v2limit")){ uint8_t v2[32]; memset(v2,0,32); { rootfhlen=sizeof rootfh; size_t l=32; uint8_t x[64]; l=sizeof x; rump_sys_getfh("/ex/f",x,&l); memcpy(v2,x,MIN(l,32)); printf("  fh len %zu\n",l);} 
		static char big[20000]; memset(big,'Z',sizeof big);
		int ls[]={8192,8193,16384}; for(int i=0;i<3;i++){ phead(100003,2,8); pop(v2,32); p(0);p(0);p(ls[i]);p(ls[i]);pop(big,ls[i]); a=ca(); printf(" len=%d ",ls[i]); status("v2 WRITE",a); if(a==0)printf("   size now=%u\n",ntohl(r[rp+1+4+1]));}
		sleep(1); struct stat st; rump_sys_stat("/ex/f",&st); printf("  on disk size=%lld\n",(long long)st.st_size);
		phead(100003,2,6); pop(v2,32); p(0);p(20000);p(0); a=ca(); status("v2 READ 20000",a); if(a==0) printf("   rn=%d datalen=%u\n",rn,ntohl(r[rp+1+17]));
		phead(100003,2,3); a=ca(); status("v2 ROOT proc3",a); phead(100003,2,7); a=ca(); status("v2 WRITECACHE proc7",a); phead(100003,2,18); a=ca(); status("v2 proc18",a);
		/* STATFS */ memcpy(v2,rootfh,MIN(rootfhlen,32)); phead(100003,2,17); pop(v2,32); a=ca(); if(a==0){uint32_t v[4];for(int i=0;i<4;i++)v[i]=g();printf("  STATFS st=%d tsize=%u bsize=%u blocks=%u\n",v[0],v[1],v[2],v[3]);}
		char nm[300]; memset(nm,'y',256);nm[256]=0; phead(100003,2,4); pop(v2,32); ps(nm); a=ca(); status("v2 LOOKUP 256",a);
		phead(100003,2,4); pop(v2,32); p(2000000); a=ca(); status("v2 LOOKUP len 2M, no data",a);
	}
	if(IS("excl")){ uint8_t f2[64]; size_t l2; uint64_t vs[]={0x1234567856789abcULL,0x12345678ffffffffULL,0x123456783b9aca00ULL}; char nm[8];
		for(int i=0;i<3;i++){ snprintf(nm,8,"e%d",i); int e=create3(nm,2,vs[i],f2,&l2); printf(" verf=%llx first=%d\n",(unsigned long long)vs[i],e); e=create3(nm,2,vs[i],f2,&l2); printf("   retransmit (new xid) same verf=%d\n",e); e=create3(nm,2,vs[i]+1,f2,&l2); printf("   other verf=%d (want 17)\n",e);}
		create3("e0",2,vs[0],f2,&l2);
		/* client SETATTR after, then retransmit */
		phead(100003,3,2); pfh(f2,l2); p(1);p(0644);p(0);p(0);p(0);p(0);p(2);p(1000);p(0); p(0); a=ca(); status("SETATTR mode+mtime",a);
		printf("   retransmit after setattr(mode,mtime): %d\n",create3("e0",2,vs[0],f2,&l2));
		phead(100003,3,6); pfh(f2,l2); p64(0);p(4); a=ca(); status("READ",a);
		printf("   retransmit after READ: %d\n",create3("e0",2,vs[0],f2,&l2));
		phead(100003,3,2); pfh(f2,l2); p(0);p(0);p(0);p(0);p(1);p(0); p(0); a=ca(); status("SETATTR atime=server",a);
		printf("   retransmit after setattr(atime): %d\n",create3("e0",2,vs[0],f2,&l2));
		phead(100003,3,8); pfh(rootfh,rootfhlen); ps("bad"); p(9); sattr_none(); a=ca(); status("CREATE how=9",a);
		/* sattr on create */
		phead(100003,3,8); pfh(rootfh,rootfhlen); ps("sa"); p(0); p(1);p(0640);p(1);p(1234);p(1);p(4321);p(1);p64(77);p(2);p(5000);p(0);p(2);p(6000);p(0); a=ca(); status("CREATE sattr",a); if(a==0){g();g();int k=g();rp+=(k+3)/4;if(g()){uint32_t ty=g();uint32_t mo=g();uint32_t nl=g();uint32_t u=g();uint32_t gg=g();uint64_t sz=g64();g64();g64();g64();g64();uint32_t at=g();g();uint32_t mt=g();printf("   ty=%u mode=%o nlink=%u uid=%u gid=%u size=%llu atime=%u mtime=%u\n",ty,mo,nl,u,gg,(unsigned long long)sz,at,mt);}}
		phead(100003,3,9); pfh(rootfh,rootfhlen); ps("sd"); p(1);p(0750);p(1);p(1234);p(1);p(4321);p(0);p(2);p(5000);p(0);p(2);p(6000);p(0); a=ca(); status("MKDIR sattr",a); if(a==0){g();g();int k=g();rp+=(k+3)/4;if(g()){g();uint32_t mo=g();g();uint32_t u=g();uint32_t gg=g();rp+=10;uint32_t at=g();g();uint32_t mt=g();printf("   mode=%o uid=%u gid=%u atime=%u mtime=%u\n",mo,u,gg,at,mt);}}
	}
	if(IS("fsinfo")){ phead(100003,3,19); pfh(rootfh,rootfhlen); a=ca(); status("FSINFO",a); if(a==0){g();postop();uint32_t v[7];for(int i=0;i<7;i++)v[i]=g();printf("   rtmax %u rtpref %u rtmult %u wtmax %u wtpref %u wtmult %u dtpref %u ",v[0],v[1],v[2],v[3],v[4],v[5],v[6]); uint64_t m=g64(); uint32_t ts=g();uint32_t tn=g();uint32_t pr=g(); printf("maxfile %llu delta %u.%u props %#x\n",(unsigned long long)m,ts,tn,pr);}
		phead(100003,3,20); pfh(rootfh,rootfhlen); a=ca(); status("PATHCONF",a); if(a==0){g();postop();uint32_t v[6];for(int i=0;i<6;i++)v[i]=g();printf("   linkmax %u namemax %u notrunc %u chownres %u caseins %u casepres %u\n",v[0],v[1],v[2],v[3],v[4],v[5]);}
		phead(100003,3,18); pfh(rootfh,rootfhlen); a=ca(); status("FSSTAT",a); if(a==0){g();postop();uint64_t x[6];for(int i=0;i<6;i++)x[i]=g64();printf("   tb %llu fb %llu ab %llu tf %llu ff %llu af %llu invar %u\n",(unsigned long long)x[0],(unsigned long long)x[1],(unsigned long long)x[2],(unsigned long long)x[3],(unsigned long long)x[4],(unsigned long long)x[5],g());}
	}
	if(IS("fh")){ uint8_t z[64]; memset(z,0x5a,64);
		phead(100003,3,1); pfh(rootfh,rootfhlen); a=ca(); status("GETATTR ok",a);
		phead(100003,3,1); pfh(z,28); a=ca(); status("GETATTR garbage 28",a);
		memcpy(z,rootfh,8); phead(100003,3,1); pfh(z,28); a=ca(); status("GETATTR good fsid bad fid",a);
		phead(100003,3,1); p(0); a=ca(); status("GETATTR len 0",a);
		phead(100003,3,1); pfh(z,8); a=ca(); status("GETATTR len 8",a);
		phead(100003,3,1); pfh(z,65); a=ca(); status("GETATTR len 65",a);
		phead(100003,3,1); p(30); pop(z,30); a=ca(); status("GETATTR len 30 pad",a);
		phead(100003,3,4); p(30); memcpy(&b[n],z,30); n+=8; p(1); a=ca(); status("ACCESS len 30",a);
		phead(100003,3,4); pfh(rootfh,rootfhlen); p(0xffffffff); a=ca(); if(a==0){g();postop();printf("  ACCESS all bits -> %#x\n",g());}
		phead(100003,3,99); a=ca(); status("v3 proc 99",a);
		phead(100003,4,0); a=ca(); printf("  vers4: ac=%d low=%u high=%u\n",a,a==2?ntohl(r[rp]):0,a==2?ntohl(r[rp+1]):0);
		phead(100004,3,0); a=ca(); status("prog 100004",a);
		ngids=16; phead(100003,3,1); pfh(rootfh,rootfhlen); a=ca(); status("AUTH_SYS 16 gids",a);
		ngids=17; phead(100003,3,1); pfh(rootfh,rootfhlen); a=ca(); status("AUTH_SYS 17 gids",a); ngids=0;
		flavor=0; phead(100003,3,1); pfh(rootfh,rootfhlen); a=ca(); status("AUTH_NONE GETATTR",a);phead(100003,3,0); a=ca(); status("AUTH_NONE NULL",a);
		flavor=6; phead(100003,3,1); pfh(rootfh,rootfhlen); a=ca(); status("flavor 6 (RPCSEC_GSS) GETATTR",a); flavor=1;
	}
	if(IS("errs")){ uint8_t d[64],f[64]; size_t dl,l; lookup3(rootfh,rootfhlen,"d",d,&dl); lookup3(rootfh,rootfhlen,"f",f,&l);
		phead(100003,3,2); pfh(d,dl); p(0);p(0);p(0);p(1);p64(0);p(0);p(0);p(0); a=ca(); status("SETATTR size on dir",a);
		phead(100003,3,12); pfh(rootfh,rootfhlen); ps("d"); a=ca(); status("REMOVE dir",a);
		if(getenv("LINKDIR")){phead(100003,3,15); pfh(d,dl); pfh(rootfh,rootfhlen); ps("dl"); a=ca(); status("LINK dir",a);}
		phead(100003,3,15); pfh(f,l); pfh(rootfh,rootfhlen); ps("f"); a=ca(); status("LINK onto existing",a);
		{uint8_t sf[64];size_t sl=0;mk("/ex/gone");lookup3(rootfh,rootfhlen,"gone",sf,&sl);rump_sys_unlink("/ex/gone");phead(100003,3,1);pfh(sf,sl);a=ca();status("GETATTR removed file",a);}
		phead(100003,3,6); pfh(d,dl); p64(0);p(4); a=ca(); status("READ dir",a);
		phead(100003,3,5); pfh(f,l); a=ca(); status("READLINK reg",a);
		phead(100003,3,16); pfh(f,l); p64(0);p64(0);p(4096); a=ca(); status("READDIR reg",a);
		phead(100003,3,21); pfh(d,dl); p64(0);p(0); a=ca(); status("COMMIT dir",a);
		phead(100003,3,11); pfh(rootfh,rootfhlen); ps("x1"); p(1 /*REG*/); a=ca(); status("MKNOD NF3REG",a);
		phead(100003,3,10); pfh(rootfh,rootfhlen); ps("sl"); sattr_none(); ps("/etc/x"); a=ca(); status("SYMLINK",a);
		phead(100003,3,10); pfh(rootfh,rootfhlen); ps("sl2"); sattr_none(); p(5); pop("a\0b/c",5); a=ca(); status("SYMLINK target with NUL",a);
		phead(100003,3,3); pfh(rootfh,rootfhlen); p(3); pop("a/b",3); a=ca(); status("LOOKUP a/b",a);
		phead(100003,3,3); pfh(rootfh,rootfhlen); p(0); a=ca(); status("LOOKUP empty",a);
		phead(100003,3,8); pfh(rootfh,rootfhlen); p(0); p(0); sattr_none(); a=ca(); status("CREATE empty",a);
		phead(100003,3,14); pfh(rootfh,rootfhlen); ps("."); pfh(rootfh,rootfhlen); ps("zz"); a=ca(); status("RENAME .",a);
		cuid=1000;cgid=1000;phead(100003,3,2); pfh(f,l); p(0);p(1);p(0);p(0);p(0);p(0);p(0);p(0); a=ca(); status("SETATTR chown non-owner",a);
		phead(100003,3,2); pfh(f,l); p(0);p(0);p(0);p(0);p(0);p(2);p(99);p(0);p(0); a=ca(); status("SETATTR mtime non-owner, mode 666",a);
		phead(100003,3,2); pfh(f,l); p(0);p(0);p(0);p(0);p(1);p(1);p(0); a=ca(); status("SETATTR times=server non-owner, mode 666",a);
	}

	if(IS("size")){ uint64_t sz[]={0x7fffffffffffffffULL,0x7ffffffffffffff0ULL,0x8000000000000000ULL,0xfffffffffffffff0ULL}; int i=getenv("I")?atoi(getenv("I")):0; lookup3(rootfh,rootfhlen,"f",fh,&fl);
		for(;i<4;i++){ phead(100003,3,2); pfh(fh,fl); p(0);p(0);p(0);p(1);p64(sz[i]);p(0);p(0);p(0); a=ca(); printf(" size=%llx ",(unsigned long long)sz[i]); status("SETATTR",a);} 
		phead(100003,3,8); pfh(rootfh,rootfhlen); ps("f"); p(0); p(0);p(0);p(0);p(1);p64(0x8000000000000000ULL);p(0);p(0); a=ca(); status("CREATE existing size=2^63",a);
	}
	if(IS("pwrite")){ signal(SIGXFSZ,SIG_IGN); int f=rump_sys_open("/ex/f",O_RDWR); ssize_t e=rump_sys_pwrite(f,"12345678",8,0x7ffffffffffffffcLL); printf(" local pwrite near OFF_MAX: %zd errno %d\n",e,e<0?errno:0); e=rump_sys_ftruncate(f,0x7fffffffffffffffLL); printf(" local ftruncate OFF_MAX: %zd errno %d\n",e,e<0?errno:0); }
	if(IS("names")){ char nm[1100]; uint8_t d[64]; size_t dl; lookup3(rootfh,rootfhlen,"d",d,&dl); lookup3(rootfh,rootfhlen,"f",fh,&fl);
		int ls[]={255,256,628,1000,1023,1024,4000}; for(int i=0;i<7;i++){ int l=ls[i]; memset(nm,'x',MIN(l,1099)); nm[MIN(l,1099)]=0; printf(" len=%d\n",l);
		#define NM() (l<1100?ps(nm):(void)(p(l)))
		phead(100003,3,3); pfh(rootfh,rootfhlen); ps(nm); a=ca(); status("LOOKUP",a); printf("   rn=%d\n",rn);
		phead(100003,3,8); pfh(rootfh,rootfhlen); ps(nm); p(0); sattr_none(); a=ca(); status("CREATE",a); printf("   rn=%d\n",rn);
		phead(100003,3,9); pfh(rootfh,rootfhlen); ps(nm); sattr_none(); a=ca(); status("MKDIR",a);
		phead(100003,3,10); pfh(rootfh,rootfhlen); ps(nm); sattr_none(); ps("t"); a=ca(); status("SYMLINK",a);
		phead(100003,3,11); pfh(rootfh,rootfhlen); ps(nm); p(7); sattr_none(); a=ca(); status("MKNOD fifo",a);
		phead(100003,3,12); pfh(rootfh,rootfhlen); ps(nm); a=ca(); status("REMOVE",a);
		phead(100003,3,13); pfh(rootfh,rootfhlen); ps(nm); a=ca(); status("RMDIR",a);
		phead(100003,3,14); pfh(rootfh,rootfhlen); ps(nm); pfh(rootfh,rootfhlen); ps("zz"); a=ca(); status("RENAME from",a);
		phead(100003,3,14); pfh(rootfh,rootfhlen); ps("f"); pfh(rootfh,rootfhlen); ps(nm); a=ca(); status("RENAME to",a);
		phead(100003,3,15); pfh(fh,fl); pfh(rootfh,rootfhlen); ps(nm); a=ca(); status("LINK",a);
		} phead(100003,3,0); a=ca(); printf(" NULL after: %d\n",a); }
	if(IS("mknodall")){ uint8_t d[64]; size_t dl; cuid=1000;cgid=1000; for(int ty=3;ty<5;ty++){ for(int r0=0;r0<3;r0++){ char n1[8]; snprintf(n1,8,"n%d%d",ty,r0); phead(100003,3,11); pfh(rootfh,rootfhlen); ps(n1); p(ty); sattr_none(); p(5);p(5); a=ca(); status("MKNOD uid1000",a);} }
		/* v2 CREATE of a device as non-root */ uint8_t v2[32]; memset(v2,0,32); memcpy(v2,rootfh,MIN(rootfhlen,32)); phead(100003,2,9); pop(v2,32); ps("v2dev"); p(020644);p(-1);p(-1);p(0x0505);p(-1);p(-1);p(-1);p(-1); a=ca(); status("v2 CREATE chr",a);
		phead(100003,3,0); a=ca(); printf(" NULL after: %d\n",a); lookup3(rootfh,rootfhlen,"f",fh,&fl); printf(" lookup rn=%d\n",rn); }
	if(IS("rdloop")){ /* list everything with a small count */ for(int k=0;k<40;k++){ char nn[40]; snprintf(nn,40,"/ex/file-%02d-%020d",k,k); mk(nn);} int counts[]={64,128,200,512,4096}; for(int c=0;c<5;c++){ uint64_t ck=0; uint64_t vf=0; int tot=0,calls=0,eof=0; while(!eof&&calls<500){ phead(100003,3,16); pfh(rootfh,rootfhlen); p64(ck);p64(vf);p(counts[c]); a=ca(); calls++; if(a!=0||ntohl(r[rp])!=0){ printf(" count=%d stat=%u after %d entries\n",counts[c],ntohl(r[rp]),tot); break;} g();postop(); vf=g64(); int e=0; while(g()){e++;rp+=2;int l=g();rp+=(l+3)/4;ck=g64();} eof=g(); tot+=e; if(e==0&&!eof){printf(" count=%d EMPTY eof=0 after %d\n",counts[c],tot);break;} } printf(" count=%d entries=%d calls=%d eof=%d\n",counts[c],tot,calls,eof);} }
	if(IS("gather")){ lookup3(rootfh,rootfhlen,"f",fh,&fl); int v=1; size_t vl=sizeof v; 
#ifndef NETMODE
{int *pv=dlsym(RTLD_DEFAULT,"rumpns_nfsrvw_procrastinate"); printf(" gather delay=%d\n",pv?*pv:-1);}
#endif
 char data[8]="abcdefg"; phead(100003,3,7); pfh(fh,fl); p64(0x7ffffffffffffffcULL);p(8);p(2);p(8);pop(data,8); a=ca(); status("WRITE near max",a); phead(100003,3,7); pfh(fh,fl); p64(0x7ffffffffffffff0ULL);p(8);p(2);p(8);pop(data,8); a=ca(); status("WRITE fits just under",a); phead(100003,3,0); a=ca(); printf(" NULL after: %d\n",a); }

	if(IS("leak")){ uint8_t v2[32]; struct rusage ru; memset(v2,0,32); memcpy(v2,rootfh,MIN(rootfhlen,32)); cuid=1000;cgid=1000; for(int k=0;k<3;k++){ for(int i=0;i<20000;i++){ phead(100003,2,9); pop(v2,32); ps("v2dev"); p(020644);p(-1);p(-1);p(0x0505);p(-1);p(-1);p(-1);p(-1); a=ca(); if(a<0)break;} getrusage(RUSAGE_SELF,&ru); printf(" after %d v2 CREATE chr: maxrss %ld KB last=%u\n",(k+1)*20000,(long)ru.ru_maxrss,rn?ntohl(r[rp]):0);} }

#ifndef NETMODE
	if(IS("client")){ static const int vers[][3]={{0,0,SOCK_DGRAM},{NFSMNT_NFSV3,0,SOCK_DGRAM},{NFSMNT_NFSV3,NFSMNT_RDIRPLUS,SOCK_DGRAM}}; static char buf[300000],rb2[300000]; int fails=0;
		#define CK(x) do{ if(!(x)){printf("  FAIL line %d: %s errno=%d\n",__LINE__,#x,errno);fails++;} }while(0)
		for(int vi=0;vi<3;vi++){ struct nfs_args na; char mp[16],pth[400]; snprintf(mp,16,"/m%d",vi); rump_sys_mkdir(mp,0777); memset(&na,0,sizeof na); na.version=NFS_ARGSVERSION; na.addr=(void*)&sv; na.addrlen=sizeof sv; na.sotype=tcp?SOCK_STREAM:vers[vi][2]; na.proto=0; na.fh=rootfh; na.fhsize=vi==0?32:rootfhlen; uint8_t f2[32]; memset(f2,0,32); memcpy(f2,rootfh,MIN(rootfhlen,32)); if(vi==0)na.fh=f2; na.flags=vers[vi][0]|vers[vi][1]; na.wsize=na.rsize=vi==0?8192:32768; na.hostname="srv"; 
		 if(rump_sys_mount(MOUNT_NFS,mp,0,&na,sizeof na)<0){printf(" vi=%d mount: %s\n",vi,strerror(errno));fails++;continue;}
		 snprintf(pth,400,"%s/t%d",mp,vi); CK(rump_sys_mkdir(pth,0755)==0); 
		 char p2[400],p3[400]; snprintf(p2,400,"%s/big",pth); for(size_t i=0;i<sizeof buf;i++)buf[i]=(char)(i*7+vi);
		 int fd=rump_sys_open(p2,O_CREAT|O_RDWR,0640); CK(fd>=0); CK(rump_sys_write(fd,buf,sizeof buf)==sizeof buf); CK(rump_sys_fsync(fd)==0); CK(rump_sys_close(fd)==0);
		 fd=rump_sys_open(p2,O_RDONLY); CK(rump_sys_read(fd,rb2,sizeof rb2)==sizeof rb2); CK(!memcmp(buf,rb2,sizeof buf)); rump_sys_close(fd);
		 struct stat st; CK(rump_sys_stat(p2,&st)==0&&st.st_size==sizeof buf&&(st.st_mode&0777)==0640);
		 snprintf(p3,400,"%s/lnk",pth); CK(rump_sys_link(p2,p3)==0); CK(rump_sys_unlink(p3)==0); CK(rump_sys_symlink("big",p3)==0); char lk[32]; CK(rump_sys_readlink(p3,lk,32)==3); CK(rump_sys_unlink(p3)==0);
		 CK(rump_sys_mkfifo(p3,0644)==0); CK(rump_sys_stat(p3,&st)==0&&S_ISFIFO(st.st_mode)); CK(rump_sys_unlink(p3)==0);
		 snprintf(p3,400,"%s/ren",pth); CK(rump_sys_rename(p2,p3)==0); CK(rump_sys_chmod(p3,0600)==0); CK(rump_sys_truncate(p3,10)==0); CK(rump_sys_unlink(p3)==0);
		 int n=vi==0?120:300; char nm[300]; for(int i=0;i<n;i++){ snprintf(p3,400,"%s/e%04d-%0*d",pth,i,(i%3)*60+1,i); fd=rump_sys_open(p3,O_CREAT|O_EXCL|O_RDWR,0644); CK(fd>=0); rump_sys_close(fd);} 
		 memset(nm,'y',255); nm[255]=0; snprintf(p3,400,"%s/%s",pth,nm); fd=rump_sys_open(p3,O_CREAT|O_RDWR,0644); CK(fd>=0); rump_sys_close(fd); CK(rump_sys_unlink(p3)==0);
		 int dfd=rump_sys_open(pth,O_RDONLY); static char db[8192]; int cnt=0,l2; while((l2=rump_sys_getdents(dfd,db,sizeof db))>0){ for(char *cp=db;cp<db+l2;){ struct dirent *de=(void*)cp; if(de->d_fileno)cnt++; cp+=de->d_reclen; } } rump_sys_close(dfd); printf(" vi=%d flags=%x entries=%d (want %d)\n",vi,na.flags,cnt,n+2); CK(cnt==n+2);
		 for(int i=0;i<n;i++){ snprintf(p3,400,"%s/e%04d-%0*d",pth,i,(i%3)*60+1,i); CK(rump_sys_unlink(p3)==0);} CK(rump_sys_rmdir(pth)==0); CK(rump_sys_unmount(mp,0)==0);
		} printf(" client fails=%d\n",fails); }
#endif

	if(IS("v2symmode")){ /* v2 SYMLINK whose sattr mode carries file type bits, then REMOVE */
		uint8_t v2[32]; memset(v2,0,32); memcpy(v2,rootfh,MIN(rootfhlen,32));
		/* mode -1 is "do not set" (RFC 1094 2.3.15); 040777 carries a type */
		uint32_t ms[]={0xffffffffu,040777}; for(int i=0;i<2;i++){ char nm[4]; snprintf(nm,4,"s%d",i+1);
		phead(100003,2,13); pop(v2,32); ps(nm); ps("abcdefgh-target"); p(ms[i]);p(-1);p(-1);p(-1);p(-1);p(-1);p(-1);p(-1); a=ca(); printf(" mode %o ",ms[i]); status("v2 SYMLINK",a);
		char pth[16]; snprintf(pth,16,"/ex/%s",nm); struct stat st; if(rump_sys_lstat(pth,&st)==0) printf("  lstat %s: mode %o (%s)\n",nm,st.st_mode,S_ISLNK(st.st_mode)?"symlink":"NOT a symlink"); else printf("  lstat %s: %s\n",nm,strerror(errno));
		phead(100003,2,10); pop(v2,32); ps(nm); a=ca(); status("v2 REMOVE",a); }
		phead(100003,3,0); a=ca(); printf(" NULL after: %d\n",a); }
	if(IS("sym1024")){ static char tg[1100]; memset(tg,'t',sizeof tg); int ls[]={1,1023,1024};
		for(int i=0;i<3;i++){ char nm[16]; snprintf(nm,16,"L%d",ls[i]); phead(100003,3,10); pfh(rootfh,rootfhlen); ps(nm); sattr_none(); p(ls[i]); pop(tg,ls[i]); a=ca(); printf(" v3 len=%d ",ls[i]); status("SYMLINK",a);}
		uint8_t v2[32]; memset(v2,0,32); memcpy(v2,rootfh,MIN(rootfhlen,32));
		for(int i=1;i<3;i++){ char nm[16]; snprintf(nm,16,"M%d",ls[i]); phead(100003,2,13); pop(v2,32); ps(nm); p(ls[i]); pop(tg,ls[i]); p(0777);p(-1);p(-1);p(-1);p(-1);p(-1);p(-1);p(-1); a=ca(); printf(" v2 len=%d ",ls[i]); status("SYMLINK",a);}
		phead(100003,3,0); a=ca(); printf(" NULL after: %d\n",a); }
	if(IS("rdperm")){ uint8_t d[64]; size_t dl; rump_sys_mkdir("/ex/p711",0711); rump_sys_chmod("/ex/p711",0711); mk("/ex/p711/secret");
		lookup3(rootfh,rootfhlen,"p711",d,&dl); cuid=1000;cgid=1000;
		phead(100003,3,16); pfh(d,dl); p64(0);p64(0);p(4096); a=ca(); status("READDIR 0711 dir as uid 1000",a);
		phead(100003,3,17); pfh(d,dl); p64(0);p64(0);p(4096);p(8192); a=ca(); status("READDIRPLUS 0711 dir as uid 1000",a);
		cuid=0;cgid=0; phead(100003,3,16); pfh(d,dl); p64(0);p64(0);p(4096); a=ca(); status("READDIR 0711 dir as root",a); }
	if(IS("dotdot")){ /* 2026-12-21: ".." as the target of RENAME and as the name of REMOVE/RMDIR */
		uint8_t d[64]; size_t dl; uint8_t v2[32];
		rump_sys_mkdir("/ex/m",0777); rump_sys_mkdir("/ex/d/e",0777); mk("/ex/g");
		if(lookup3(rootfh,rootfhlen,"d",d,&dl)){ printf("  LOOKUP d failed\n"); exit(1); }
		phead(100003,3,3); pfh(d,dl); ps(".."); a=ca(); status("v3 LOOKUP d/..",a);
		phead(100003,3,12); pfh(d,dl); ps(".."); a=ca(); status("v3 REMOVE d/..",a);
		phead(100003,3,13); pfh(d,dl); ps(".."); a=ca(); status("v3 RMDIR d/..",a);
		phead(100003,3,14); pfh(d,dl); ps(".."); pfh(rootfh,rootfhlen); ps("zz"); a=ca(); status("v3 RENAME from d/..",a);
		printf("  next: RENAME with d/.. as the target (rename lock held by nfsrv_rename)\n");
		phead(100003,3,14); pfh(rootfh,rootfhlen); ps("f"); pfh(d,dl); ps(".."); a=ca(); status("v3 RENAME f to d/..",a);
		phead(100003,3,14); pfh(rootfh,rootfhlen); ps("m"); pfh(d,dl); ps(".."); a=ca(); status("v3 RENAME dir m to d/..",a);
		memset(v2,0,32); memcpy(v2,d,MIN(dl,32));
		{ uint8_t r2[32]; memset(r2,0,32); memcpy(r2,rootfh,MIN(rootfhlen,32));
		  phead(100003,2,11); pop(r2,32); ps("g"); pop(v2,32); ps(".."); a=ca(); status("v2 RENAME g to d/..",a); }
		phead(100003,3,0); a=ca(); printf("  NULL after: %d\n",a);
		{ struct stat st; printf("  /ex/f %s, /ex/m %s, /ex/d %s\n", rump_sys_stat("/ex/f",&st)?"gone":"there", rump_sys_stat("/ex/m",&st)?"gone":"there", rump_sys_stat("/ex/d",&st)?"gone":"there"); }
	}
	if(IS("umnt")){ /* MOUNT v3 UMNT, AUTH_NONE, at the port in MNTPORT; paths of 1023 and 1024 bytes */
		static char pth[1100]; struct sockaddr_in s0=sv; sv.sin_port=htons(atoi(getenv("MNTPORT")?getenv("MNTPORT"):"0")); flavor=0;
		if(tcp){ rump_sys_close(cs); cs=rump_sys_socket(AF_INET,SOCK_STREAM,0); if(rump_sys_connect(cs,(void*)&sv,sizeof sv)<0) err(1,"connect mountd"); }
		int ls[]={1023,1024}; for(int i=0;i<2;i++){ memset(pth,'/',ls[i]); phead(100005,3,3); p(ls[i]); pop(pth,ls[i]); a=ca(); printf(" UMNT len=%d accept_stat=%d\n",ls[i],a);}
		phead(100005,3,0); a=ca(); printf(" mountd NULL after: %d\n",a); sv=s0; flavor=1; }
	if(IS("wbench")){ static char d[8192]; struct timespec t0,t1; int v; lookup3(rootfh,rootfhlen,"f",fh,&fl); for(int st=0;st<3;st+=2){ clock_gettime(CLOCK_MONOTONIC,&t0); for(int i=0;i<3000;i++){ phead(100003,3,7); pfh(fh,fl); p64((uint64_t)(i%64)*8192);p(8192);p(st);p(8192);pop(d,8192); a=ca(); if(a||ntohl(r[rp]))printf("err\n"); } clock_gettime(CLOCK_MONOTONIC,&t1); printf(" stable=%d 3000 WRITE %.2fs\n",st,(t1.tv_sec-t0.tv_sec)+(t1.tv_nsec-t0.tv_nsec)/1e9); } clock_gettime(CLOCK_MONOTONIC,&t0); for(int i=0;i<3000;i++){ phead(100003,3,21); pfh(fh,fl); p64(0);p(0); a=ca(); } clock_gettime(CLOCK_MONOTONIC,&t1); printf(" 3000 COMMIT %.2fs\n",(t1.tv_sec-t0.tv_sec)+(t1.tv_nsec-t0.tv_nsec)/1e9); }
	exit(0);
}
