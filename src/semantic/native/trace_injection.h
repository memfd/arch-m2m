/* SPDX-License-Identifier: MIT */
/* Native libc fork is preserved; only the new child namespace PID is selected. */
static void read_mem(pid_t pid,uintptr_t p,void *buffer,size_t n){
    check(n%sizeof(long)==0,"aligned read size");
    for(size_t k=0;k<n;k+=sizeof(long)){
        errno=0;long w=ptrace(PTRACE_PEEKDATA,pid,(void*)(p+k),0);
        if(w==-1&&errno)die("PEEKDATA");
        memcpy((char*)buffer+k,&w,sizeof(w));
    }
}
static void write_mem(pid_t pid,uintptr_t p,const void *buffer,size_t n){
    check(n%sizeof(long)==0,"aligned write size");
    for(size_t k=0;k<n;k+=sizeof(long)){
        long w;memcpy(&w,(const char*)buffer+k,sizeof(w));
        req(PTRACE_POKEDATA,pid,(void*)(p+k),(void*)w);
    }
}

struct injection {
    int active;
    pid_t desired;
    uintptr_t scratch;
    unsigned char prior[128];
    struct user_regs_struct before;
};

static void restore_context(pid_t pid,const struct injection *inj){
    struct user_regs_struct r;req(PTRACE_GETREGS,pid,0,&r);
    r.rdi=inj->before.rdi;r.rsi=inj->before.rsi;r.orig_rax=inj->before.orig_rax;
    write_mem(pid,inj->scratch,inj->prior,sizeof(inj->prior));
    req(PTRACE_SETREGS,pid,0,&r);
    struct user_regs_struct verified;unsigned char saved[128];
    req(PTRACE_GETREGS,pid,0,&verified);read_mem(pid,inj->scratch,saved,sizeof(saved));
    check(verified.rdi==inj->before.rdi&&verified.rsi==inj->before.rsi&&verified.orig_rax==inj->before.orig_rax,"argument registers restored readback");
    check(!memcmp(saved,inj->prior,sizeof(saved)),"scratch restored readback");
}

static void inject(pid_t pid,struct injection *inj,pid_t desired){
    struct user_regs_struct r;req(PTRACE_GETREGS,pid,0,&r);
    struct clone_args a={0};
    if(r.orig_rax==SYS_clone){
        check(r.rsi==0,"only fork-like zero-stack clone supported");
        a.flags=r.rdi&~(uint64_t)CSIGNAL;a.exit_signal=r.rdi&CSIGNAL;
        a.parent_tid=r.rdx;a.child_tid=r.r10;a.tls=r.r8;
    }else if(r.orig_rax==SYS_fork){a.exit_signal=SIGCHLD;
    }else if(r.orig_rax==SYS_clone3){
        check(r.rsi<=sizeof(a)&&r.rsi>=64,"supported clone3 args size");
        unsigned char raw[128]={0};size_t n=(r.rsi+7)&~(size_t)7;
        read_mem(pid,r.rdi,raw,n);memcpy(&a,raw,r.rsi);
        check(a.stack==0&&a.stack_size==0,"only fork-like clone3 supported");
        check(a.set_tid==0&&a.set_tid_size==0,"no preexisting explicit PID array");
    }else{check(0,"unsupported fork entry");}
    check(!(a.flags&(CLONE_VM|CLONE_THREAD|CLONE_VFORK)),"fork-only flags");
    inj->active=1;inj->desired=desired;inj->before=r;
    inj->scratch=(r.rsp-512)&~(uintptr_t)15;
    read_mem(pid,inj->scratch,inj->prior,sizeof(inj->prior));
    unsigned char replacement[128]={0};
    a.set_tid=inj->scratch+112;a.set_tid_size=1;
    memcpy(replacement,&a,sizeof(a));memcpy(replacement+112,&desired,sizeof(desired));
    write_mem(pid,inj->scratch,replacement,sizeof(replacement));
    r.orig_rax=SYS_clone3;r.rax=SYS_clone3;r.rdi=inj->scratch;r.rsi=sizeof(a);
    req(PTRACE_SETREGS,pid,0,&r);
}
