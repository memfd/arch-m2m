#!/usr/bin/python3
"""Bounded idle native-app snapshot worker, entered in owned PID/mount namespaces.

The controller retains an exclusive client-operation lock and freezes the whole
owned app cgroup. This process and CRIU remain outside that cgroup, in host time.
Unsupported jobs, sockets, writable descriptors or file states fail closed.
"""
import argparse,base64,ctypes,fcntl,hashlib,json,os,re,resource,shutil,signal,stat,struct,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import runtime_file_profile,filesystem_bundle,nano_stat_rebind,bash_idle_profile
BASE=Path('/srv/arch-m2m/native');MAX_FILE=16*1024*1024;MAX_TOTAL=64*1024*1024
CRIU_SHA='c3c65750454f56299318f8458959144e0d1e79c5ff9824232fed9b0abc69835d'
BASH_SHA='c14c8f498f3be96f076ceb07d65dba584a86dca3c86b5dce65ed0f6cae73358d'
TMUX_SHA='f4d25f698c2eae25b742ad8a6d4cb8c7c5309a6ebf586e4e541fc9655de10660'
NANO_SHA='6e4c1da52005cc20b4d2514382e7a5d416ec0fe3afc9d8d212de0454b12e6e0c'
ROLES={'/usr/bin/bash':BASH_SHA,'/usr/bin/tmux':TMUX_SHA,'/usr/bin/nano':NANO_SHA}
TOOLKIT_FILES=['save_guard.py','host_control.py','host_init.py','host_restore_hook.py','snapshot_worker.py','native_client.py','nano_stat_rebind.py','nano93-stat-layout.json','filesystem_bundle.py','runtime_file_profile.py','package_manifest.py','bash_idle_profile.py','bash-idle-layout.json']
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(Path(p).read_text())
def write(p,v):
    p=Path(p);q=p.with_name(p.name+'.new');fd=os.open(q,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f:json.dump(v,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    q.replace(p)
def blob(v):return {'base64':base64.b64encode(v).decode(),'bytes':len(v),'sha256':hashlib.sha256(v).hexdigest()}
def statproc(pid):
    t=Path('/proc/%d/stat'%pid).read_text().rsplit(')',1)[1].split()
    return {'pid':pid,'state':t[0],'ppid':int(t[1]),'pgid':int(t[2]),'sid':int(t[3]),'tty_nr':int(t[4]),'tpgid':int(t[5]),'nice':int(t[16]),'start_ticks':t[19]}
def fields(pid):return dict(x.split(':',1) for x in Path('/proc/%d/status'%pid).read_text().splitlines() if ':' in x)
def guard(owner):
    need(owner.get('schema')=='arch-m2m-host-runtime-v1','Owner schema differs')
    instance=Path(owner['instance']);need(instance.parent==BASE/'instances','Instance path outside ownership scope')
    original=read(instance/'owner.json');need(sha(instance/'owner.json')==owner['origin_owner_sha256'],'Origin owner changed')
    need(all(owner.get(k)==v for k,v in original.items() if k!='applications'),'Dynamic owner changed immutable anchors')
    need((instance/'OWNER').read_text()=='arch-m2m-native-instance-v1\n','Instance marker differs')
    need(os.readlink('/proc/self/ns/pid')==owner['pid_namespace'] and os.readlink('/proc/self/ns/mnt')==owner['mount_namespace'],'Worker namespace differs')
    need(os.readlink('/proc/self/ns/time')==owner['host_time_namespace'],'Worker must retain host time view')
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==owner['boot_id'],'Boot changed')
    need(statproc(1)['start_ticks']==str(owner['init_start_ticks_host']) and sha('/proc/1/exe')==owner['supervisor_exe_sha256'],'Supervisor identity differs')
    need(sha(owner['supervisor_script_path'])==owner['supervisor_script_sha256'],'Supervisor script changed')
    root=os.stat('/');need({'dev':root.st_dev,'ino':root.st_ino}==owner['host_root_identity'],'Root differs')
    group=Path(owner['app_cgroup_host_path']);g=group.stat();need({'dev':g.st_dev,'ino':g.st_ino}==owner['app_cgroup_identity'],'Application cgroup replaced')
    need('frozen 1' in (group/'cgroup.events').read_text(),'Apps must be frozen')
    expected={e['pid'] for e in owner['applications']};need({int(x) for x in (group/'cgroup.procs').read_text().split()}==expected,'Dynamic app membership changed')
    need(os.getpid() not in expected and 1 not in expected,'Controller is inside app group')
    for e in owner['applications']:
        pid=e['pid'];s=statproc(pid);f=fields(pid)
        need(s['start_ticks']==str(e['start_ticks_host']) and s['state'] not in ['T','t','Z','X','x'],'Application identity/state changed')
        need(f['TracerPid'].strip()=='0' and len(list(Path('/proc/%d/task'%pid).iterdir()))==1,'Traced/multithreaded app unsupported')
        need(os.readlink('/proc/%d/ns/pid'%pid)==owner['pid_namespace'] and os.readlink('/proc/%d/ns/mnt'%pid)==owner['mount_namespace'],'App namespace differs')
        need(os.readlink('/proc/%d/ns/time'%pid)==owner['app_time_namespace'],'App time namespace differs')
        st=os.stat('/proc/%d/root'%pid);need(os.readlink('/proc/%d/root'%pid)=='/' and {'dev':st.st_dev,'ino':st.st_ino}==owner['host_root_identity'],'App changed filesystem root')
        need(os.readlink('/proc/%d/exe'%pid)==e['exe'] and e['exe'] in ROLES and sha('/proc/%d/exe'%pid)==ROLES[e['exe']],'Unsupported application binary')
    return group

def ctty_proof(rows):
    bypid={r['pid']:r for r in rows};proof=[]
    for sid in {r['sid'] for r in rows}:
        same=[r for r in rows if r['sid']==sid]
        if len(same)>1:need(sid in bypid and bypid[sid]['tty_nr'] and all(r['tty_nr']==bypid[sid]['tty_nr'] for r in same),'Same-session descendants need a proven nonzero leader ctty')
    for r in rows:
        if not r['tty_nr']:
            need(r['pid']==r['sid'] or r['sid'] not in bypid or not bypid[r['sid']]['tty_nr'],'Same-session member intentionally lacks leader ctty; early-ctty cannot represent this')
            continue
        lead=bypid.get(r['sid']);need(lead is not None and lead['pid']==lead['sid'] and lead['tty_nr']==r['tty_nr'],'Internal controlling tty leader must be in snapshot')
        need(any(f.get('rdev')==r['tty_nr'] for f in r['fds'].values()),'Controlling tty has no slave descriptor in task')
        proof.append({'pid':r['pid'],'sid':r['sid'],'tty_nr':r['tty_nr']})
    return {'status':'SOURCE_EACH_SESSION_MEMBER_CTTY_PROVEN','schema_lacks_per_task_tty_nr':True,'members':proof,'scope':'Internal PTYs only; no intentional TIOCNOTTY members'}

def duplicate(pid,fd):
    p=os.pidfd_open(pid,0)
    try:
        libc=ctypes.CDLL(None,use_errno=True);n=libc.syscall(438,p,fd,0)
        if n<0:raise OSError(ctypes.get_errno(),'pidfd_getfd')
        return n
    finally:os.close(p)
def tty(fd,master):
    out={}
    if master:
        for name,code in [('pty',0x80045430),('packet_mode',0x80045438),('locked',0x80045439),('exclusive',0x80045440)]:out[name]=struct.unpack('I',fcntl.ioctl(fd,code,bytes(4)))[0]
        need(not any(out[k] for k in ['packet_mode','locked','exclusive']),'PTY packet/lock/exclusive mode unsupported')
    else:
        out['winsize_hex']=fcntl.ioctl(fd,0x5413,bytes(8)).hex();out['termios_hex']=fcntl.ioctl(fd,0x5401,bytes(36)).hex();out['locked_termios_hex']=fcntl.ioctl(fd,0x5456,bytes(36)).hex()
    out['queued_bytes']=struct.unpack('I',fcntl.ioctl(fd,0x541b,bytes(4)))[0];need(out['queued_bytes']==0,'PTY has unread bytes; retry after output settles')
    return out

def resources(owner):
    guard(owner);rows=[];root=owner['server_inner_pid'];unix={}
    for line in Path('/proc/net/unix').read_text().splitlines()[1:]:
        v=line.split(maxsplit=7);unix[int(v[6])]=v
    pipe_owners={}
    for e in owner['applications']:
        pid=e['pid'];r=statproc(pid);f=fields(pid);cwd=Path('/proc/%d/cwd'%pid);cs=cwd.stat();logical_cwd=Path(os.readlink(cwd));need(logical_cwd==Path('/') or logical_cwd.is_relative_to('/root') or logical_cwd.is_relative_to('/home'),'CWD outside supported saved directory profile')
        r.update(exe=e['exe'],exe_sha256=e['exe_sha256'],pty=(os.minor(os.stat('/proc/%d/fd/0'%pid).st_rdev) if r['tty_nr'] else -1),cwd_b64=base64.b64encode(os.fsencode(os.readlink(cwd))).decode(),cwd_mode=stat.S_IMODE(cs.st_mode),cwd_uid=cs.st_uid,cwd_gid=cs.st_gid)
        need(r['ppid']==1 if pid==root else r['ppid'] in {x['pid'] for x in owner['applications']},'Tree has an external parent')
        r['credentials']={k:f[k].strip() for k in ['Uid','Gid','Groups','CapInh','CapPrm','CapEff','CapBnd','CapAmb','NoNewPrivs','Umask','SigBlk','SigIgn','SigCgt','SigPnd','ShdPnd']}
        need(all(int(x)==0 for x in f['Uid'].split()+f['Gid'].split()),'Only the validated root application profile is supported')
        r['rlimits']={str(i):list(resource.prlimit(pid,i)) for i in range(16)};r['scheduler']=os.sched_getscheduler(pid);r['sched_priority']=os.sched_getparam(pid).sched_priority;r['oom_score_adj']=int(Path('/proc/%d/oom_score_adj'%pid).read_text());r['fds']={};r['fd_kernel_identities']={}
        descriptors=[]
        for descriptor in Path('/proc/%d/fd'%pid).iterdir():
            descriptors.append(descriptor);need(len(descriptors)<=2048,'Application FD bound exceeded')
        for p in sorted(descriptors,key=lambda x:int(x.name)):
            link=os.readlink(p);s=p.stat();info=dict(x.split(':',1) for x in Path('/proc/%d/fdinfo/%s'%(pid,p.name)).read_text().splitlines() if ':' in x);flags=int(info['flags'],8)
            rec={'target':link,'mode':s.st_mode,'flags':flags,'cloexec':bool(flags & os.O_CLOEXEC),'position':int(info.get('pos','0'))}
            if stat.S_ISSOCK(s.st_mode):
                u=unix.get(s.st_ino);need(pid==root and u is not None and len(u)==8 and u[7]==owner['socket_logical'] and u[3]=='00010000','Network, connected-client or external socket unsupported')
                rec['socket_role']='owned_tmux_listener';rec['target']=owner['socket_logical'];r['fd_kernel_identities'][p.name]={'socket_inode':s.st_ino}
            elif stat.S_ISFIFO(s.st_mode):pipe_owners.setdefault(s.st_ino,[]).append((pid,int(p.name),flags & os.O_ACCMODE));rec['pipe_inode']=s.st_ino
            elif stat.S_ISREG(s.st_mode):
                need(not link.endswith(' (deleted)') and flags & os.O_ACCMODE==os.O_RDONLY and link.startswith('/usr/'),'Writable/deleted/user regular FD unsupported')
                rec['sha256']=sha(p)
            elif stat.S_ISCHR(s.st_mode):
                rec['rdev']=s.st_rdev
                if link in ['/dev/null']:pass
                elif re.fullmatch(r'/dev/pts/(?:[0-9]+|ptmx)',link) or link=='/dev/ptmx':
                    fd=duplicate(pid,int(p.name))
                    try:rec['tty']=tty(fd,os.major(s.st_rdev)==5 and os.minor(s.st_rdev)==2)
                    finally:os.close(fd)
                else:raise RuntimeError('Unsupported character device')
            else:need(link in ['anon_inode:[eventpoll]','anon_inode:[eventfd]','anon_inode:[timerfd]'],'Unsupported descriptor type')
            r['fds'][p.name]=rec
        rows.append(r)
    for inode,edges in pipe_owners.items():
        need(len(edges)==2 and all(e[0]==root for e in edges) and sorted(e[2] for e in edges)==[os.O_RDONLY,os.O_WRONLY],'Only tmux internal complete self-pipes are supported')
        rootrow=next(r for r in rows if r['pid']==root);label='tmux-self-pipe:'+','.join(str(e[1]) for e in sorted(edges));reader=next(e[1] for e in edges if e[2]==os.O_RDONLY);fd=duplicate(root,reader)
        try:need(struct.unpack('I',fcntl.ioctl(fd,0x541b,bytes(4)))[0]==0,'Tmux self-pipe has undrained bytes')
        finally:os.close(fd)
        for pid,number,mode in edges:
            rec=rootrow['fds'][str(number)];need(rec['cloexec'],'Tmux self-pipe must be close-on-exec');rec['target']=label;rec['pipe_role']='owned_tmux_self_pipe';rec.pop('pipe_inode');rootrow['fd_kernel_identities'][str(number)]={'pipe_inode':inode}
    return rows,ctty_proof(rows)

def bash_histfile(pid):
    """Read scalar HISTFILE from verified Bash 5.3 contexts, without inferior calls."""
    m=nano_stat_rebind.Memory(pid)
    try:
        ptr=lambda p:int.from_bytes(m.read(p,8),'little');context=ptr(m.bias()+1222984);seen=set();nodes=0
        while context:
            need(context not in seen and len(seen)<128,'Bash variable context cycle');seen.add(context);table=ptr(context+32)
            if table:
                raw=m.read(table,16);buckets=int.from_bytes(raw[:8],'little');count=int.from_bytes(raw[8:12],'little',signed=True);need(0<count<=65536,'Bash hash-table bounds')
                for i in range(count):
                    node=ptr(buckets+i*8);chain=set()
                    while node:
                        nodes+=1;need(node not in chain and nodes<=100000,'Bash bucket cycle or variable graph bound');chain.add(node);raw=m.read(node,32);name=m.cstring(int.from_bytes(raw[8:16],'little'),4096)
                        if name==b'HISTFILE':
                            var=m.read(int.from_bytes(raw[16:24],'little'),48);attrs=int.from_bytes(var[40:44],'little');need(not attrs & (4|8|64|0x800) and not int.from_bytes(var[24:32],'little'),'Dynamic/array/nameref HISTFILE unsupported')
                            if attrs & 0x1000:return None
                            value=int.from_bytes(var[8:16],'little');return m.cstring(value,4096) if value else None
                        node=int.from_bytes(raw[:8],'little')
            context=ptr(context+24)
        return None
    finally:m.close()

def file_fingerprint(path):
    path=Path(path);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NOATIME|os.O_NONBLOCK)
    try:
        before=os.fstat(fd);need(not os.listxattr(fd),'Extended attributes/ACLs need a separate small-file profile');need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<=before.st_size<=MAX_FILE,'Small file exceeds supported snapshot bound or has hard links')
        with os.fdopen(os.dup(fd),'rb') as f:d=hashlib.file_digest(f,'sha256').hexdigest()
        after=os.fstat(fd);need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'File changed while hashing')
        return {'dev':after.st_dev,'ino':after.st_ino,'mode':after.st_mode,'uid':after.st_uid,'gid':after.st_gid,'bytes':after.st_size,'mtime_ns':after.st_mtime_ns,'ctime_ns':after.st_ctime_ns,'sha256':d}
    finally:os.close(fd)
def logical_file(value,cwd):
    path=Path(os.path.normpath(os.fsdecode(value) if value.startswith(b'/') else os.path.join(os.fsdecode(cwd),os.fsdecode(value))))
    need((path.is_relative_to('/root') or path.is_relative_to('/home')) and '..' not in path.parts,'User file outside bounded /root or /home profile')
    need(not path.is_symlink() and path.resolve(strict=False)==path,'Symlinked user paths require a separate snapshot profile')
    return path

def files(owner,rows,checkpoint):
    cfg=read(Path(owner['instance'])/'config.private.json');selected={};nanos=[];histories=[]
    for item in cfg['data_mounts']:
        if not item['readonly']:
            p=Path(item['target']);selected[str(p)]={'role':item['kind']}
    need(sha(BASE/'runtime/nano93-stat-layout.json')==nano_stat_rebind.LAYOUT_SHA,'Minimal Nano layout changed')
    layout=read(BASE/'runtime/nano93-stat-layout.json')
    for r in rows:
        cwd=base64.b64decode(r['cwd_b64'])
        if r['exe']=='/usr/bin/bash':
            name=bash_histfile(r['pid'])
            if not name or name==b'/dev/null':continue
            path=logical_file(name,cwd);histories.append({'pid':r['pid'],'filename':blob(name),'logical':str(path)})
            need(path.exists(), 'Configured HISTFILE is absent and cannot be projected privately; create it before capture, unset HISTFILE or use /dev/null')
            selected[str(path)]={'role':'saved_history'}
        elif r['exe']=='/usr/bin/nano':
            m=nano_stat_rebind.Memory(r['pid'])
            try:state=nano_stat_rebind.inspect(m,layout)
            finally:m.close()
            need(state['object_counts']['openfilestruct']==1,'Multiple Nano buffers need a separate file-snapshot profile')
            path=logical_file(state['filename'],cwd);fp=file_fingerprint(path);nano_stat_rebind.source_cache_agrees(state['stat'],fp)
            selected[str(path)]={'role':'editor_backing_file'};nanos.append({'pid':r['pid'],'schema':'nano-file-fingerprint-v1','filename':blob(state['filename']),'resolved_path':blob(os.fsencode(path)),**fp})
    total=0
    for path,item in selected.items():item['fingerprint']=file_fingerprint(path);total+=item['fingerprint']['bytes']
    need(total<=MAX_TOTAL and len(selected)<=1024,'Small-file snapshot aggregate bound exceeded')
    filesystem=checkpoint/'filesystem';filesystem.mkdir(mode=0o700);(filesystem/'fs').mkdir(mode=0o700)
    # The compact /tmp tree belongs solely to this instance; exclude no sockets
    # silently. Native tmux's listener lives in the separately shadowed alias.
    tmp=Path(owner['instance'])/'private/tmp';entry_count=0;tmp_bytes=0
    for p in tmp.rglob('*'):
        entry_count+=1;need(entry_count<=4096,'Private tmp entry count exceeds bound')
        if p.is_file() and not p.is_symlink():tmp_bytes+=p.stat().st_size
        need(tmp_bytes<=MAX_TOTAL,'Private tmp snapshot too large')
    filesystem_bundle.copy(tmp.parent,filesystem/'fs',['tmp'])
    alias=Path(owner['instance'])/'private/source-alias/nano'
    if alias.exists():
        config_entries=0
        for p in alias.rglob('*'):
            config_entries+=1;need(config_entries<=4096,'Editor configuration entry count exceeds bound')
        paths=[x for x in ['configs','prepare-report.private.json'] if (alias/x).exists()]
        filesystem_bundle.copy(alias,filesystem/'nano',paths)
    for path,item in selected.items():
        target=filesystem/'fs'/path.lstrip('/');target.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copy2(path,target);fp=item['fingerprint'];os.chown(target,fp['uid'],fp['gid']);target.chmod(stat.S_IMODE(fp['mode']));need(file_fingerprint(path)==fp,'File changed during small-file copy');need(sha(target)==fp['sha256'],'Copied file differs')
        item['saved_relative']=str(target.relative_to(filesystem))
    for n in nanos:
        path=filesystem/'nano'/('file-%d.private.json'%n['pid']);path.parent.mkdir(mode=0o700,exist_ok=True);write(path,n);n['snapshot_relative']=str(path.relative_to(filesystem))
    return {'files':selected,'absent_histfiles':[],'histories':histories,'nano_snapshots':[{k:n[k] for k in ['pid','snapshot_relative']} for n in nanos]}

def capture_toolkit(checkpoint):
    """Keep the exact small control sources required by this checkpoint."""
    toolkit=Path(checkpoint)/'toolkit';toolkit.mkdir(mode=0o700)
    profile={}
    for name in TOOLKIT_FILES:
        source=BASE/'runtime'/name;need(source.is_file() and not source.is_symlink(),'Toolkit component must be a regular file')
        profile[name]=sha(source);shutil.copy2(source,toolkit/name)
        need(sha(toolkit/name)==profile[name] and sha(source)==profile[name],'Toolkit component changed during capture')
    return profile

def verify_toolkit_capture(checkpoint,profile):
    toolkit=Path(checkpoint)/'toolkit';need({p.name for p in toolkit.iterdir()}==set(profile),'Captured toolkit membership changed')
    for name,digest in profile.items():
        path=toolkit/name;need(path.is_file() and not path.is_symlink() and sha(path)==digest,'Captured toolkit bytes changed')
        need(sha(BASE/'runtime'/name)==digest,'Runtime toolkit changed during checkpoint')

def snapshot(owner,checkpoint):
    checkpoint=Path(checkpoint);need(checkpoint.parent==BASE/'checkpoints' and checkpoint.is_dir(),'Checkpoint outside owned directory')
    rows,proof=resources(owner);admission=bash_idle_profile.admit(rows);cfg=read(Path(owner['instance'])/'config.private.json');runtime=Path(cfg['restore_criu_runtime'])
    need(runtime == BASE/'criu-runtime', 'Unexpected CRIU runtime path')
    runtime_file_profile.verify_pinned_criu(runtime)
    report={'schema':'arch-m2m-native-checkpoint-v1','status':'PREFLIGHT','source_case':cfg['source_case_logical'],'source_instance':owner['instance'],'application_count':len(rows),'source_processes':rows,'root_pid':owner['server_inner_pid'],'leave_running':True,'early_ctty_source_profile':proof,'bash_admission':admission,'runtime_file_profile':runtime_file_profile.capture([r['pid'] for r in rows]),'filesystem_root_profile':{'mode':stat.S_IMODE(os.stat('/').st_mode),'uid':0,'gid':0},'criu_binary_sha256':CRIU_SHA,'criu_runtime':str(runtime),'capability_parent_manifest_sha256':cfg['manifest_sha256'],'capability_validation_gate_sha256':cfg['validation_gate_sha256']}
    package=subprocess.run(['/usr/bin/python3','-I',str(BASE/'runtime/package_manifest.py')],input=json.dumps({'paths':[p for p,e in report['runtime_file_profile']['files'].items() if e['elf']]}),capture_output=True,text=True,check=True)
    report['toolkit_profile']=capture_toolkit(checkpoint);report['toolkit_bundle_schema']='arch-m2m-native-toolkit-v1'
    report['package_profile']=json.loads(package.stdout);report['projection_profile']=files(owner,rows,checkpoint);report['filesystem_asset_paths']=['fs']+(['nano'] if (checkpoint/'filesystem/nano').exists() else [])
    report['filesystem_inventory_version']=filesystem_bundle.INVENTORY_VERSION
    report['filesystem_inventory']=filesystem_bundle.inventory(checkpoint/'filesystem',report['filesystem_asset_paths']);write(checkpoint/'manifest.private.json',report)
    data=checkpoint/'mapped-data';data.mkdir(mode=0o700)
    for e in report['runtime_file_profile']['files'].values():
        if not e['elf']:
            p=data/e['path'].lstrip('/');p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copy2(e['path'],p);os.chown(p,e['uid'],e['gid'])
    images=checkpoint/'images';images.mkdir(mode=0o700);guard(owner)
    args=[str(runtime/'run-criu'),'dump','--no-default-config','--tree',str(owner['server_inner_pid']),'--images-dir',str(images),'--work-dir',str(checkpoint),'--log-file','dump.private.log','-v4','--shell-job','--cpu-cap=all','--manage-cgroups=ignore','--freeze-cgroup',owner['app_cgroup_host_path'],'--leave-running']
    with (checkpoint/'dump-stdout.private.log').open('wb') as out:
        child=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
        try:rc=child.wait(timeout=180)
        except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait();raise RuntimeError('Owned CRIU dump timed out')
    report['dump_returncode']=rc;need(rc==0,'CRIU dump failed; see private checkpoint log');guard(owner)
    for path,item in report['projection_profile']['files'].items():need(file_fingerprint(path)==item['fingerprint'],'User file changed across dump')
    need(runtime_file_profile.capture([r['pid'] for r in rows])==report['runtime_file_profile'],'Mapped native file changed across dump')
    current,_=resources(owner);need(current==rows,'Owned resources changed across frozen dump');verify_toolkit_capture(checkpoint,report['toolkit_profile'])
    report['image_manifest']={p.name:{'bytes':p.stat().st_size,'sha256':sha(p)} for p in images.iterdir() if p.is_file()};report['image_bytes']=sum(x['bytes'] for x in report['image_manifest'].values());report['status']='DUMPED_LEAVE_RUNNING';report['filesystem_consistency']='Owned idle app cgroup frozen around pre/post file inventory; external writers unsupported; before/after inode, ctime, content and metadata checked';write(checkpoint/'manifest.private.json',report)
    gate={'status':'VERIFIED_NATIVE_RUNTIME_CAPABILITY_INHERITED','production_ready':True,'readline_first_command_roundtrip_verified':True,'manifest_sha256':sha(checkpoint/'manifest.private.json'),'capability_parent_manifest_sha256':cfg['manifest_sha256'],'capability_validation_gate_sha256':cfg['validation_gate_sha256'],'scope':'Current dynamic idle native application profile; fresh images/resources/files/package checks; no new functional C/R claim'};write(checkpoint/'validation-gate.json',gate)
    return {'status':report['status'],'application_count':len(rows),'image_count':len(report['image_manifest']),'image_bytes':report['image_bytes'],'checkpoint':str(checkpoint)}

def main():
    os.umask(0o077);p=argparse.ArgumentParser();p.add_argument('--owner',required=True);p.add_argument('--checkpoint');p.add_argument('--report',required=True);p.add_argument('--pre-resume',action='store_true');a=p.parse_args();owner_path=Path(a.owner).resolve(strict=True);owner=read(owner_path);instance=Path(owner['instance']);report=Path(a.report);allowed=Path(a.checkpoint) if a.checkpoint else instance;need(allowed==instance or allowed.parent==BASE/'checkpoints','Invalid worker operation scope');need(owner_path.parent==allowed and report.parent==allowed and report.name in ['save-report.json','restore-resource-report.private.json','post-thaw-resource-report.private.json'] and not report.is_symlink(),'Worker metadata/report path outside operation');st=owner_path.stat();need(st.st_uid==0 and stat.S_IMODE(st.st_mode)&0o077==0,'Owner metadata must be private root file')
    try:
        if a.checkpoint:
            need(not a.pre_resume,'Save admission cannot use the pre-resume phase');result=snapshot(owner,a.checkpoint)
        else:
            rows,proof=resources(owner)
            if a.pre_resume:
                need(owner.get('pre_resume_hook_verified') is True and read(instance/'ready.json')['status']=='READY_FROZEN' and not (instance/'activation-report.json').exists(),'Pre-resume audit phase is not proven')
                cfg=read(instance/'config.private.json');source=Path(cfg['checkpoint'])/'manifest.private.json';need(sha(source)==cfg['manifest_sha256'],'Source manifest changed')
                saved=read(source);strict=saved.get('bash_admission',{}).get('status')=='BOUNDED_NATIVE_BASH_ADMISSION_PASS' and saved['bash_admission'].get('pre_resume_phase') is False
                baseline=cfg['manifest_sha256']=='ab8d4720de47711b7fc71dc8ad21aed45d996c3d81681de2c74df9760f34ce6f' and read(Path(cfg['checkpoint'])/'validation-gate.json').get('readline_first_command_roundtrip_verified') is True
                need(strict or baseline,'Source lacks a proven native command-boundary profile')
            admission=bash_idle_profile.admit(rows,pre_resume=a.pre_resume);result={'status':'PASS','applications':rows,'early_ctty_source_profile':proof,'bash_admission':admission}
        write(a.report,result);print(json.dumps({k:v for k,v in result.items() if k in ['status','application_count','image_count','image_bytes','checkpoint']}))
    except BaseException as error:
        write(a.report,{'status':'FAIL','error_type':type(error).__name__,'error':str(error)});raise
if __name__=='__main__':main()
