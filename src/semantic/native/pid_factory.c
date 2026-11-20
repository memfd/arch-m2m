/* SPDX-License-Identifier: MIT
 * Fresh native PID/PTY constructor. Never imports source registers or code.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/sched.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <linux/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char casepath[256],secret[80],supervisor_script[512],socket_dir[256];
static int listener=-1,reservations[64],logfd=-1,ready_write=-1;
static char app_cgroup[320];
static long long source_mono_ns,source_boot_ns,mono_offset_ns,boot_offset_ns;
static pid_t rootpid,outer_pid;
static int pty_slots,host_mode;
static long highest_application_pid;
static void die(const char *s){perror(s);_exit(1);}
static void check(int c,const char *s){if(!c){fprintf(stderr,"FAIL:%s\n",s);_exit(2);}}
static void req(enum __ptrace_request request,pid_t pid,void *addr,void *data){if(ptrace(request,pid,addr,data)<0)die("ptrace");}
#include "trace_injection.h"
struct record {pid_t parent,pid;int pty;unsigned long long start;};
static struct record records[256];static int nrecords;
static struct injection parent_inj,child_inj;
static pid_t traced=0,desired=0;
static int desired_pty=-1,armed=0,parent_done=0,child_done=0,event_seen=0,sealed=0;
static unsigned long long traced_start;
static pid_t pending_parent;

static unsigned long long start_ticks(pid_t p){
    char path[80],buf[4096];snprintf(path,sizeof(path),"/proc/%d/stat",p);
    int fd=open(path,O_RDONLY|O_CLOEXEC);if(fd<0)die("open stat");ssize_t n=read(fd,buf,sizeof(buf)-1);close(fd);check(n>0,"stat bytes");buf[n]=0;
    char *tail=strrchr(buf,')');check(tail!=NULL,"stat comm delimiter");tail++;
    for(int i=0;i<=19;i++){
        while(*tail==' ')tail++;
        char *end=strchr(tail,' ');
        if(i==19)return strtoull(tail,NULL,10);
        check(end!=NULL,"stat field");tail=end+1;
    }
    return 0;
}
static void linktext(const char *path,char *buf,size_t size){ssize_t n=readlink(path,buf,size-1);if(n<0)die("readlink");buf[n]=0;}
static void eventlog(const char *kind,pid_t p,pid_t child,int pty){
    dprintf(logfd,"{\"event\":\"%s\",\"parent\":%d,\"child\":%d,\"pty\":%d,\"parent_context_restored\":%s,\"child_context_restored\":%s}\n",kind,p,child,pty,parent_done?"true":"false",child_done?"true":"false");fsync(logfd);
}
static int allowed_parent(pid_t p){
    if(p==rootpid)return start_ticks(p)==records[0].start;
    for(int i=1;i<nrecords;i++)if(records[i].pid==p)return start_ticks(p)==records[i].start;
    return 0;
}
static void setup_mounts(void){
    check(getpid()==1,"semantic supervisor PID1");
    FILE *status=fopen("/proc/self/status","r");check(status!=NULL,"initial proc status");char *line=NULL;size_t cap=0;
    while(getline(&line,&cap,status)>0)if(!strncmp(line,"NSpid:",6)){outer_pid=(pid_t)strtol(line+6,NULL,10);break;}
    free(line);fclose(status);check(outer_pid>1,"outer PID captured before private proc mount");
    if(setsid()<0)die("supervisor setsid");
    if(mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL)<0)die("private propagation");
    if(mount("proc","/proc","proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL)<0)die("private proc");
    FILE *limit=fopen("/proc/sys/kernel/pid_max","r");long pid_limit=0;check(limit&&fscanf(limit,"%ld",&pid_limit)==1,"read PID bound");fclose(limit);
    check(highest_application_pid+8192<pid_limit,"PID space for constructor controllers");
    int cursor=open("/proc/sys/kernel/ns_last_pid",O_WRONLY|O_CLOEXEC);check(cursor>=0,"private PID cursor");
    char cursor_text[64];int cursor_n=snprintf(cursor_text,sizeof(cursor_text),"%ld\n",highest_application_pid+1024);check(write(cursor,cursor_text,(size_t)cursor_n)==cursor_n,"reserve helper PID region");close(cursor);
    const char *dirs[]={"root","home","tmp","run","var"};
    for(unsigned i=0;i<sizeof(dirs)/sizeof(dirs[0]);i++){
        if(host_mode==1&&strcmp(dirs[i],"tmp"))continue;
        if(host_mode==2&&!strcmp(dirs[i],"run"))continue;
        if(host_mode==2&&!strcmp(dirs[i],"var"))continue;
        char source[512],target[80];snprintf(source,sizeof(source),"%s/fs/%s",casepath,dirs[i]);snprintf(target,sizeof(target),"/%s",dirs[i]);
        if(mount(source,target,NULL,MS_BIND,NULL)<0)die("private user directory binding");
    }
    if(host_mode&&strncmp(socket_dir,"/tmp/",5)){
        char alias[512];snprintf(alias,sizeof(alias),"%s/fs/alias",casepath);
        if(mount(alias,socket_dir,NULL,MS_BIND,NULL)<0)die("private socket alias binding");
    }
    if(host_mode){
        if(mount("devpts","/dev/pts","devpts",MS_NOSUID|MS_NOEXEC,"newinstance,gid=5,mode=620,ptmxmode=666")<0)die("private host devpts");
        struct stat ptx,pts;
        check(stat("/dev/ptmx",&ptx)==0&&stat("/dev/pts/ptmx",&pts)==0,"ptmx identities");
        if(ptx.st_dev!=pts.st_dev||ptx.st_ino!=pts.st_ino)
            if(mount("/dev/pts/ptmx","/dev/ptmx",NULL,MS_BIND,NULL)<0)die("private host ptmx binding");
    }else{
    if(mount("tmpfs","/dev","tmpfs",MS_NOSUID,"mode=755,size=16m")<0)die("private dev");
    struct {const char *n;int a,b;} devs[]={{"null",1,3},{"zero",1,5},{"random",1,8},{"urandom",1,9},{"tty",5,0}};
    for(unsigned i=0;i<sizeof(devs)/sizeof(devs[0]);i++){char path[80];snprintf(path,sizeof(path),"/dev/%s",devs[i].n);if(mknod(path,S_IFCHR|0666,makedev(devs[i].a,devs[i].b))<0)die("mknod");if(chmod(path,0666)<0)die("device chmod");}
    if(mkdir("/dev/pts",0755)<0)die("mkdir pts");
    if(mount("devpts","/dev/pts","devpts",MS_NOSUID|MS_NOEXEC,"newinstance,gid=5,mode=620,ptmxmode=666")<0)die("private devpts");
    if(symlink("pts/ptmx","/dev/ptmx")<0)die("ptmx link");
    if(symlink("/proc/self/fd","/dev/fd")<0)die("fd link");
    if(mkdir("/dev/shm",01777)<0)die("mkdir shm");
    if(mount("tmpfs","/dev/shm","tmpfs",MS_NOSUID|MS_NODEV,"mode=1777,size=16m")<0)die("private shm");
    struct statvfs st;check(statvfs("/usr",&st)==0&&(st.f_flag&ST_RDONLY),"stock usr remains read-only");
    check(statvfs("/etc",&st)==0&&(st.f_flag&ST_RDONLY),"stock etc remains read-only");
    int net=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);if(net<0)die("loopback socket");
    struct ifreq ifr={0};strcpy(ifr.ifr_name,"lo");if(ioctl(net,SIOCGIFFLAGS,&ifr)<0)die("loopback get flags");ifr.ifr_flags|=IFF_UP;if(ioctl(net,SIOCSIFFLAGS,&ifr)<0)die("loopback up");close(net);
    }
    for(int i=0;i<pty_slots;i++){
        int fd=open("/dev/ptmx",O_RDWR|O_NOCTTY|O_CLOEXEC);if(fd<0)die("reserve ptmx");int index=-1;
        if(ioctl(fd,TIOCGPTN,&index)<0)die("reserved PTY index");
        check(index==i,"reserved sequential PTYs");reservations[i]=fd;
    }
}
static long long read_clock_ns(clockid_t clock){struct timespec ts;check(clock_gettime(clock,&ts)==0,"clock read");return (long long)ts.tv_sec*1000000000LL+ts.tv_nsec;}
static void setup_time_namespace(void){
    long long mono=read_clock_ns(CLOCK_MONOTONIC),boot=read_clock_ns(CLOCK_BOOTTIME);
    mono_offset_ns=source_mono_ns-mono;boot_offset_ns=source_boot_ns-boot;
    int fd=open("/proc/self/timens_offsets",O_WRONLY|O_CLOEXEC);if(fd<0)die("time namespace offsets");
    const char *names[]={"monotonic","boottime"};long long values[]={mono_offset_ns,boot_offset_ns};
    for(int i=0;i<2;i++){long long sec=values[i]/1000000000LL,ns=values[i]%1000000000LL;if(ns<0){sec--;ns+=1000000000LL;}char line[128];int n=snprintf(line,sizeof(line),"%s %lld %lld\n",names[i],sec,ns);check(write(fd,line,(size_t)n)==n,"set private time offset");}
    close(fd);
}
static void setup_app_cgroup(void){
    const char *name=strrchr(casepath,'/');check(name&&name[1],"case cgroup name");
    if(host_mode){
        char path[256];int fd=open("/proc/self/cgroup",O_RDONLY|O_CLOEXEC);check(fd>=0,"host cgroup read");
        ssize_t n=read(fd,path,sizeof(path)-1);close(fd);check(n>4,"host cgroup record");path[n]=0;
        check(!strncmp(path,"0::/system.slice/arch-m2m-semantic-",strlen("0::/system.slice/arch-m2m-semantic-")),"dedicated semantic service cgroup");
        char *nl=strchr(path,'\n');if(nl)*nl=0;
        check(strstr(path,".service")!=NULL,"semantic service suffix");
        check(snprintf(app_cgroup,sizeof(app_cgroup),"/sys/fs/cgroup%s/apps",path+3)<(int)sizeof(app_cgroup),"host cgroup path bound");
    }else check(snprintf(app_cgroup,sizeof(app_cgroup),"/sys/fs/cgroup/%s-apps",name+1)<(int)sizeof(app_cgroup),"cgroup path bound");
    if(mkdir(app_cgroup,0755)<0)die("own app cgroup");
}
static void record_clock_proof(void){
    char path[512],ns[128];snprintf(path,sizeof(path),"%s/clock-proof.json",casepath);linktext("/proc/self/ns/time",ns,sizeof(ns));
    FILE*f=fopen(path,"w");check(f!=NULL,"clock proof file");chmod(path,0600);
    fprintf(f,"{\"source_monotonic_ns\":%lld,\"source_boottime_ns\":%lld,\"monotonic_offset_ns\":%lld,\"boottime_offset_ns\":%lld,\"current_monotonic_ns\":%lld,\"current_boottime_ns\":%lld,\"time_namespace\":\"%s\",\"app_cgroup\":\"%s\"}\n",source_mono_ns,source_boot_ns,mono_offset_ns,boot_offset_ns,read_clock_ns(CLOCK_MONOTONIC),read_clock_ns(CLOCK_BOOTTIME),ns,app_cgroup);fclose(f);
}
static void child_setup_failed(int code){dprintf(logfd,"{\"event\":\"child_setup_failure\",\"code\":%d,\"errno\":%d}\n",code,errno);_exit(code);}
static void create_tmux(void){
    pid_t pid=rootpid;struct clone_args args={0};args.exit_signal=SIGCHLD;args.set_tid=(uint64_t)(uintptr_t)&pid;args.set_tid_size=1;
    pid_t child=(pid_t)syscall(SYS_clone3,&args,sizeof(args));if(child<0)die("tmux clone3 set_tid");
    if(child==0){
        if(setsid()<0)child_setup_failed(91);
        char cgfile[512];snprintf(cgfile,sizeof(cgfile),"%s/cgroup.procs",app_cgroup);int cg=open(cgfile,O_WRONLY|O_CLOEXEC);if(cg<0)child_setup_failed(97);char pidtext[32];int pn=snprintf(pidtext,sizeof(pidtext),"%d\n",rootpid);if(write(cg,pidtext,(size_t)pn)!=pn)child_setup_failed(98);close(cg);
        gid_t group=0;if(setgroups(1,&group)<0)child_setup_failed(96);
        check(getgid()==0,"native root group");
        umask(022); /* source application mask; supervisor evidence stays077 */
        char sock[512];snprintf(sock,sizeof(sock),"%s/server.sock",socket_dir);
        int fd=open("/dev/null",O_RDWR|O_CLOEXEC);if(fd<0)child_setup_failed(92);
        if(dup2(fd,0)<0||dup2(fd,1)<0||dup2(fd,2)<0)child_setup_failed(93);
        if(fd>2)close(fd);
        char *argv[]={"/usr/bin/tmux","-D","-f","/dev/null","-S",sock,NULL};
        char *env[]={"PATH=/usr/bin:/bin","HOME=/root","USER=root","LOGNAME=root","SHELL=/usr/bin/bash","TERM=screen-256color","LC_ALL=C.UTF-8","HISTFILE=/dev/null",NULL};
        if(chdir("/root")<0)child_setup_failed(94);
        execve(argv[0],argv,env);child_setup_failed(95);
    }
    check(child==rootpid,"tmux exact PID");
    records[0]=(struct record){1,rootpid,-1,start_ticks(rootpid)};nrecords=1;
}
static void create_listener(void){
    char path[512];snprintf(path,sizeof(path),"%s/control.sock",casepath);
    listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);if(listener<0)die("control socket");
    struct sockaddr_un addr={.sun_family=AF_UNIX};check(strlen(path)<sizeof(addr.sun_path),"control socket path bound");strcpy(addr.sun_path,path);
    if(bind(listener,(void*)&addr,sizeof(addr))<0)die("bind control");
    if(chmod(path,0600)<0)die("chmod control");
    if(listen(listener,8)<0)die("listen control");
    snprintf(path,sizeof(path),"%s/trace-events.jsonl",casepath);logfd=open(path,O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC,0600);if(logfd<0)die("trace log");
}
static void write_ready(void){
    char path[512],pidns[128],mntns[128],sock[512];snprintf(sock,sizeof(sock),"%s/server.sock",socket_dir);
    for(int i=0;i<2000;i++){struct stat st;if(stat(sock,&st)==0)break;int status=0;pid_t ended=waitpid(rootpid,&status,WNOHANG);if(ended==rootpid){dprintf(logfd,"{\"event\":\"tmux_startup_exit\",\"wait_status\":%d}\n",status);check(0,"native tmux exited before socket readiness");}usleep(10000);if(i==1999)die("tmux socket timeout");}
    char exe[128];snprintf(path,sizeof(path),"/proc/%d/exe",rootpid);linktext(path,exe,sizeof(exe));check(!strcmp(exe,"/usr/bin/tmux"),"stock tmux executable");check(getsid(rootpid)==rootpid&&getpgid(rootpid)==rootpid,"tmux session identity");
    linktext("/proc/self/ns/pid",pidns,sizeof(pidns));linktext("/proc/self/ns/mnt",mntns,sizeof(mntns));
    snprintf(path,sizeof(path),"%s/ready.pending",casepath);FILE *f=fopen(path,"wx");check(f!=NULL,"ready file");chmod(path,0600);
    fprintf(f,"{\"status\":\"READY\",\"inner_init_pid\":1,\"inner_init_start_ticks\":\"%llu\",\"outer_init_pid\":%d,\"pid_namespace\":\"%s\",\"mount_namespace\":\"%s\",\"root_pid\":%d,\"root_start_ticks\":\"%llu\",\"reserved_pty_slots\":%d}\n",start_ticks(1),outer_pid,pidns,mntns,rootpid,records[0].start,pty_slots);
    check(fclose(f)==0,"finish ready file");
    char final_path[512];snprintf(final_path,sizeof final_path,"%s/ready.json",casepath);
    if(rename(path,final_path)<0)die("publish ready file");
    /* The systemd main launcher must outlive startup. Otherwise systemd can
     * trim the still-empty apps cgroup before the tmux child joins it. */
    check(ready_write>=0&&write(ready_write,"R",1)==1,"launcher readiness notification");
    close(ready_write);ready_write=-1;
}
static void status_json(int fd){
    dprintf(fd,"{\"ok\":true,\"root_pid\":%d,\"armed\":%s,\"traced_parent\":%d,\"desired_pid\":%d,\"desired_pty\":%d,\"injection_active\":%s,\"children\":[",rootpid,armed?"true":"false",traced,desired,desired_pty,parent_inj.active?"true":"false");
    for(int i=1;i<nrecords;i++)dprintf(fd,"%s{\"parent\":%d,\"pid\":%d,\"pty\":%d,\"start_ticks\":\"%llu\"}",i==1?"":",",records[i].parent,records[i].pid,records[i].pty,records[i].start);
    dprintf(fd,"],\"native_constructor_only\":true}\n");
}
static void arm(int fd,pid_t parent,pid_t child,int pty){
    if(sealed||armed||traced||parent_inj.active||child_inj.active){dprintf(fd,"{\"ok\":false,\"error\":\"already_armed\"}\n");return;}
    if(child<=1||child==rootpid||pty< -1||pty>=pty_slots||!allowed_parent(parent)){dprintf(fd,"{\"ok\":false,\"error\":\"invalid_identity\"}\n");return;}
    char path[80];snprintf(path,sizeof(path),"/proc/%d",child);if(access(path,F_OK)==0){dprintf(fd,"{\"ok\":false,\"error\":\"desired_pid_exists\"}\n");return;}
    if(pty>=0&&reservations[pty]<0){dprintf(fd,"{\"ok\":false,\"error\":\"pty_not_reserved\"}\n");return;}
    /* Every earlier released slot must still be held by a live application. */
    for(int i=1;i<nrecords;i++)if(records[i].pty>=0){snprintf(path,sizeof(path),"/dev/pts/%d",records[i].pty);if(access(path,F_OK)<0){dprintf(fd,"{\"ok\":false,\"error\":\"prior_pty_lost\"}\n");return;}}
    unsigned long opts=PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACEFORK|PTRACE_O_TRACECLONE|PTRACE_O_TRACEEXEC|PTRACE_O_EXITKILL;
    req(PTRACE_SEIZE,parent,0,(void*)opts);req(PTRACE_INTERRUPT,parent,0,0);int st;check(waitpid(parent,&st,__WALL)==parent&&WIFSTOPPED(st),"arm seized stop");
    pending_parent=parent;traced=parent;traced_start=start_ticks(parent);desired=child;desired_pty=pty;armed=1;parent_done=child_done=event_seen=0;memset(&parent_inj,0,sizeof(parent_inj));memset(&child_inj,0,sizeof(child_inj));
    if(pty>=0){close(reservations[pty]);reservations[pty]=-1;}
    req(PTRACE_SYSCALL,parent,0,0);eventlog("armed",parent,child,pty);dprintf(fd,"{\"ok\":true,\"ready_for_native_fork\":true,\"parent\":%d,\"pid\":%d,\"pty\":%d}\n",parent,child,pty);
}
static void trace_events(void){
    int st;pid_t p;
    while((p=waitpid(-1,&st,__WALL|WNOHANG))>0){
        if(WIFEXITED(st)||WIFSIGNALED(st)){
            eventlog("exit",p,0,-1);if(p==rootpid)check(0,"stock tmux exited");if(p==traced||(p==desired&&armed))check(0,"armed task exited");continue;
        }
        if(!WIFSTOPPED(st))continue;
        if(p==desired&&child_inj.active){restore_context(p,&child_inj);req(PTRACE_DETACH,p,0,0);child_inj.active=0;child_done=1;eventlog("child_native_context_restored_detached",pending_parent,p,desired_pty);}
        else if(p==traced){
            check(start_ticks(p)==traced_start,"traced parent start identity");unsigned event=(unsigned)st>>16;int sig=WSTOPSIG(st);
            if(event==PTRACE_EVENT_FORK||event==PTRACE_EVENT_CLONE){unsigned long child=0;req(PTRACE_GETEVENTMSG,p,0,&child);check(armed&&child==(unsigned)desired&&parent_inj.active,"expected exact native fork event");event_seen=1;}
            else if(sig==(SIGTRAP|0x80)){
                struct ptrace_syscall_info info={0};if(ptrace(PTRACE_GET_SYSCALL_INFO,p,sizeof(info),&info)<0)die("syscall info");
                if(info.op==PTRACE_SYSCALL_INFO_ENTRY&&(info.entry.nr==SYS_clone||info.entry.nr==SYS_fork||info.entry.nr==SYS_clone3)){
                    check(armed&&!parent_inj.active&&!child_inj.active,"single armed native fork");inject(p,&parent_inj,desired);child_inj=parent_inj;eventlog("native_fork_rewritten",p,desired,desired_pty);
                }else if(info.op==PTRACE_SYSCALL_INFO_EXIT&&parent_inj.active){
                    check(info.exit.rval==desired,"native parent sees exact child PID");restore_context(p,&parent_inj);parent_inj.active=0;parent_done=1;req(PTRACE_DETACH,p,0,0);eventlog("parent_native_context_restored_detached",p,desired,desired_pty);traced=0;
                }
            }
            if(traced){int deliver=0;if(!event&&sig!=(SIGTRAP|0x80)&&sig!=SIGTRAP)deliver=sig;req(PTRACE_SYSCALL,p,0,(void*)(long)deliver);}
        }else check(0,"unexpected traced stop");
        if(armed&&parent_done&&child_done&&event_seen){
            check(nrecords<256,"record capacity");records[nrecords++]=(struct record){pending_parent,desired,desired_pty,start_ticks(desired)};
            eventlog("native_fork_complete",pending_parent,desired,desired_pty);
            armed=0;
        }
    }
    if(p<0&&errno!=ECHILD&&errno!=EINTR)die("wait events");
}
static void command(void){
    int fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC);if(fd<0){if(errno==EAGAIN||errno==EINTR)return;die("accept");}
    struct ucred peer;socklen_t len=sizeof(peer);check(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len)==0&&peer.uid==0,"root control peer");
    struct timeval timeout={3,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    char request[256];size_t total=0;ssize_t n;while(total<sizeof(request)-1){n=recv(fd,request+total,sizeof(request)-1-total,0);if(n<=0)break;total+=(size_t)n;if(memchr(request,'\n',total))break;}if(!total){close(fd);return;}request[total]=0;
    char token[80],op[40];int parent=0,child=0,pty=-1;int count=sscanf(request,"%79s %39s %d %d %d",token,op,&parent,&child,&pty);
    if(count<2||strcmp(token,secret)){dprintf(fd,"{\"ok\":false,\"error\":\"authorization\"}\n");close(fd);return;}
    if(!strcmp(op,"STATUS")||!strcmp(op,"READY"))status_json(fd);
    else if(!strcmp(op,"ARM")&&count==5){arm(fd,parent,child,pty);}
    else if(!strcmp(op,"AFTER")){
        if(armed||traced||parent_inj.active||child_inj.active)dprintf(fd,"{\"ok\":false,\"retry\":true}\n");
        else{for(int i=1;i<nrecords;i++)if(records[i].parent==0)records[i].parent=pending_parent;status_json(fd);}
    }else if(!strcmp(op,"DETACH")){
        if(armed||parent_inj.active||child_inj.active)dprintf(fd,"{\"ok\":false,\"error\":\"fork_in_progress\"}\n");
        else if(traced){req(PTRACE_INTERRUPT,traced,0,0);int st;check(waitpid(traced,&st,__WALL)==traced&&WIFSTOPPED(st),"detach interrupt");req(PTRACE_DETACH,traced,0,0);traced=0;armed=0;dprintf(fd,"{\"ok\":true,\"detached_without_sigstop\":true}\n");}
        else dprintf(fd,"{\"ok\":true,\"detached_without_sigstop\":true}\n");
    }else if(!strcmp(op,"SEAL")){
        if(armed||traced||parent_inj.active||child_inj.active)dprintf(fd,"{\"ok\":false,\"error\":\"fork_in_progress\"}\n");
        else{int closed=0;for(int i=0;i<pty_slots;i++)if(reservations[i]>=0){close(reservations[i]);reservations[i]=-1;closed++;}sealed=1;dprintf(fd,"{\"ok\":true,\"sealed\":true,\"unused_ptys_closed\":%d}\n",closed);}
    }else if(!strcmp(op,"HANDOFF")){
        if(!sealed||armed||traced||parent_inj.active||child_inj.active)dprintf(fd,"{\"ok\":false,\"error\":\"not_sealed\"}\n");
        else{
            char control[512];
            struct stat st;check(lstat(supervisor_script,&st)==0&&S_ISREG(st.st_mode)&&st.st_uid==0&&!(st.st_mode&0022),"owned handoff script");
            dprintf(fd,"{\"ok\":true,\"handoff\":true}\n");close(fd);close(listener);close(logfd);
            snprintf(control,sizeof(control),"%s/control.sock",casepath);unlink(control);
            execl("/usr/bin/python3","/usr/bin/python3","-I",supervisor_script,casepath,(char*)NULL);die("native supervisor handoff");
        }
    }else if(!strcmp(op,"STOP")){dprintf(fd,"{\"ok\":true,\"stopping_only_owned_namespace\":true}\n");close(fd);_exit(0);}
    else dprintf(fd,"{\"ok\":false,\"error\":\"unknown_command\"}\n");
    close(fd);
}
static void inner(void){setup_mounts();record_clock_proof();create_listener();create_tmux();write_ready();for(;;){trace_events();struct pollfd p={listener,POLLIN,0};int rc=poll(&p,1,armed?1:100);if(rc<0&&errno!=EINTR)die("poll");if(rc>0&&(p.revents&POLLIN))command();}}
int main(int argc,char **argv){
    check(argc==11&&getuid()==0,"case token clocks rootpid ptyslots maxpid supervisor socketdir mode required");
    host_mode=!strcmp(argv[10],"host")?1:(!strcmp(argv[10],"host-private")?2:0);check(host_mode||!strcmp(argv[10],"lab"),"unknown factory mode");
    check(strlen(argv[8])<sizeof(supervisor_script)&&argv[8][0]=='/'&&!strstr(argv[8],".."),"supervisor script path");
    strcpy(supervisor_script,argv[8]);
    check(strlen(argv[9])<sizeof(socket_dir)&&argv[9][0]=='/'&&!strstr(argv[9],".."),"socket directory path");
    strcpy(socket_dir,argv[9]);
    if(host_mode){
        check(strstr(socket_dir,"/work/cases/integration/case-")==socket_dir||strstr(socket_dir,"/tmp/")==socket_dir,"bounded logical socket alias");
        check(strstr(supervisor_script,"/srv/arch-m2m/semantic/runtime/")==supervisor_script,"pinned supervisor runtime path");
    }
    const char *prefix=host_mode?"/srv/arch-m2m/semantic/instances/":"/work/semantic/native/case-";
    check(strstr(argv[1],prefix)==argv[1]&&strlen(argv[1])<sizeof(casepath)&&!strstr(argv[1],".."),"owned semantic case prefix");
    check(strlen(argv[2])==64,"control token length");strcpy(casepath,argv[1]);strcpy(secret,argv[2]);umask(077);signal(SIGPIPE,SIG_IGN);
    struct stat owner;check(lstat(casepath,&owner)==0&&S_ISDIR(owner.st_mode)&&owner.st_uid==0&&!(owner.st_mode&0077),"private case directory");
    rootpid=(pid_t)strtol(argv[5],NULL,10);pty_slots=(int)strtol(argv[6],NULL,10);
    highest_application_pid=strtol(argv[7],NULL,10);
    check(rootpid>1&&highest_application_pid>=rootpid&&pty_slots>0&&pty_slots<=64,"bounded PID/PTY configuration");
    source_mono_ns=strtoll(argv[3],NULL,10);source_boot_ns=strtoll(argv[4],NULL,10);check(source_mono_ns>0&&source_boot_ns>0,"source clocks positive");
    /* The controller exclusively holds this file until it has validated
     * PID1 and published its owner. The service remains responsible for the
     * child even if systemd-run's client vanishes during that interval. */
    int startup_fd=-1;
    if(host_mode){
        char startup_path[512];snprintf(startup_path,sizeof startup_path,"%s/startup.lock",casepath);
        startup_fd=open(startup_path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if(startup_fd<0)die("open startup lease");
        check(flock(startup_fd,LOCK_EX|LOCK_NB)<0&&errno==EWOULDBLOCK,"controller must hold startup lease");
    }
    int nsflags=CLONE_NEWPID|CLONE_NEWNS|CLONE_NEWTIME;
    if(!host_mode)nsflags|=CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWNET;
    if(unshare(nsflags)<0)die("private native constructor namespaces");
    setup_time_namespace();setup_app_cgroup();
    int ready_pipe[2];if(pipe2(ready_pipe,O_CLOEXEC)<0)die("launcher readiness pipe");
    pid_t child=fork();if(child<0)die("init fork");
    if(!child){if(startup_fd>=0)close(startup_fd);close(ready_pipe[0]);ready_write=ready_pipe[1];inner();_exit(1);}
    close(ready_pipe[1]);
    struct pollfd notification={ready_pipe[0],POLLIN|POLLHUP,0};
    int available=0;long long readiness_deadline=read_clock_ns(CLOCK_MONOTONIC)+30000000000LL;
    for(;;){
        long long remaining=readiness_deadline-read_clock_ns(CLOCK_MONOTONIC);
        if(remaining<=0){available=0;break;}
        available=poll(&notification,1,(int)((remaining+999999LL)/1000000LL));
        if(available>=0||errno!=EINTR)break;
    }
    char ready=0;ssize_t received=-1;
    if(available>0){do{received=read(ready_pipe[0],&ready,1);}while(received<0&&errno==EINTR);}
    close(ready_pipe[0]);
    if(startup_fd>=0&&received==1&&ready=='R'){
        /* Eager rollback is also performed by the Python caller on error.
         * This path covers SIGKILL before an owner could be registered. */
        int rc;do{rc=flock(startup_fd,LOCK_EX);}while(rc<0&&errno==EINTR);
        char committed=0;
        if(rc<0||pread(startup_fd,&committed,1,0)!=1||committed!='R')ready=0;
        close(startup_fd);
    }
    if(available<=0||received!=1||ready!='R'){
        int saved=errno,status=0;
        /* This is our freshly forked PID1 only; it owns no source processes. */
        if(kill(child,SIGKILL)<0&&errno!=ESRCH)perror("failed startup child kill");
        while(waitpid(child,&status,0)<0&&errno==EINTR){}
        fprintf(stderr,"native PID1 failed readiness: poll=%d received=%zd wait_status=%d errno=%d\n",available,received,status,saved);
        return 1;
    }
    printf("{\"namespace_init_outer_lab_pid\":%d}\n",child);fflush(stdout);return 0;
}
