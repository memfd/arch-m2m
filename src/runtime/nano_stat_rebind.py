#!/usr/bin/python3
"""Portable, guarded Nano9.3 stat-cache identity reconciliation.

Default is read-only. --apply changes at most one existing144-byte struct stat.
No exporter, debug tree, target function calls, file-content writes, or commands
from user data are needed. Caller must enter the owner's PID/mount namespaces
while retaining HOST time namespace; owner records use host-clock start ticks.
"""
import argparse,base64,fcntl,hashlib,json,os,stat,struct,sys,time
from pathlib import Path

BASE=Path('/srv/arch-m2m/native')
NANO_SHA='6e4c1da52005cc20b4d2514382e7a5d416ec0fe3afc9d8d212de0454b12e6e0c'
LAYOUT_SHA='aa279cf87e5368de391a0db429f2b160473c22f1ac56e7ae98d60b5d494b2785'
MAX_FILE=16*1024*1024;MAX_GRAPH=128*1024*1024;MAX_NODES=200000;MAX_STRING=16*1024*1024
class GuardError(RuntimeError):pass

def need(value,message):
    if not value:raise GuardError(message)
def digest(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def stat_pid(pid):
    tail=Path('/proc/%d/stat'%pid).read_text().rsplit(')',1)[1].split()
    return {'pid':pid,'state':tail[0],'ppid':int(tail[1]),'start_ticks_host':tail[19]}
def ns(pid,kind):return os.readlink('/proc/%s/ns/%s'%(pid,kind))
def file_identity(path):
    s=os.stat(path);return {'dev':s.st_dev,'ino':s.st_ino}
def encoded_bytes(value):
    need(isinstance(value,dict),'Encoded filename missing')
    data=base64.b64decode(value['base64'],validate=True)
    need(len(data)==value['bytes'] and hashlib.sha256(data).hexdigest()==value['sha256'],'Encoded filename fingerprint differs')
    need(b'\0' not in data and len(data)<=4096,'Invalid filename bytes')
    return data

def load_profile(owner_path,pid,snapshot_path=None):
    path=Path(owner_path);need(not path.is_symlink(),'Owner path is a symlink');path=path.resolve(strict=True)
    owner=json.loads(path.read_text());need(owner.get('schema')=='arch-m2m-host-runtime-v1','Wrong owner schema')
    instance=Path(owner['instance']).resolve(strict=True)
    need(instance.parent==BASE/'instances' and path==instance/'owner.json','Owner instance/path mismatch')
    need((BASE/'OWNER').read_text()=='arch-m2m-native-runtime-v1\n','Runtime prefix ownership differs')
    need((instance/'OWNER').read_text()=='arch-m2m-native-instance-v1\n','Instance ownership differs')
    st=path.stat();need(st.st_uid==0 and stat.S_IMODE(st.st_mode)&0o077==0,'Owner is not private root-owned metadata')
    need(owner.get('root_path')=='/' and owner.get('host_filesystem_used') is True and owner.get('centos_rootfs_used') is False,'Owner is not a native host-root profile')
    entries=owner['applications'];need(0<len(entries)<=256,'Invalid application allowlist size')
    need(len({x['pid'] for x in entries})==len(entries) and len({x['host_pid'] for x in entries})==len(entries),'Duplicate application identity')
    entry=next((x for x in entries if x['pid']==pid),None);need(entry is not None,'Target PID not allowlisted')
    need(entry['exe']=='/usr/bin/nano' and entry['exe_sha256']==NANO_SHA,'Target is not pinned stock Nano9.3')
    profile=owner['nano_profile'];need(profile['elf_sha256']==NANO_SHA and profile['layout_sha256']==LAYOUT_SHA,'Nano profile pins differ')
    layout_path=Path(profile['layout_path']).resolve(strict=True);need(digest(layout_path)==LAYOUT_SHA,'Minimal layout hash differs')
    layout=json.loads(layout_path.read_text());need(layout['schema']=='nano93-stat-cache-layout-v1' and layout['elf_sha256']==NANO_SHA,'Minimal layout identity differs')
    need(layout['types']['stat']['size']==144 and layout['pointer_bytes']==8 and layout['byte_order']=='little','Unsupported native layout')
    allowed=[x for x in owner['file_snapshots'] if x['pid']==pid]
    if snapshot_path is not None:
        selected=Path(snapshot_path).resolve(strict=True);allowed=[x for x in allowed if Path(x['path']).resolve(strict=True)==selected]
    need(len(allowed)==1,'Exactly one pinned file snapshot is required')
    spec=allowed[0];snap_path=Path(spec['path']).resolve(strict=True)
    need(snap_path.is_relative_to(instance/'private'),'File snapshot is outside private instance metadata')
    need(digest(snap_path)==spec['sha256'],'File snapshot hash differs')
    snapshot=json.loads(snap_path.read_text());need(snapshot['schema']=='nano-file-fingerprint-v1','Unknown file snapshot schema')
    return owner,entry,layout,snapshot,{'owner_path':path,'owner_sha256':digest(path),'layout_path':layout_path,'snapshot_path':snap_path,'snapshot_sha256':spec['sha256'],'instance':instance}

def guard(owner,entry,context):
    need(os.geteuid()==0,'Privileged read/write access required')
    need(digest(context['owner_path'])==context['owner_sha256'],'Owner changed during operation')
    need(owner['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'Boot identity differs')
    need(ns('self','pid')==owner['pid_namespace'] and ns('self','mnt')==owner['mount_namespace'],'Helper is outside owned PID/mount namespaces')
    need(ns('self','time')==owner['host_time_namespace'],'Helper must remain in HOST time namespace')
    need(ns(1,'pid')==owner['pid_namespace'] and ns(1,'mnt')==owner['mount_namespace'],'PID1 namespace identity differs')
    need(ns(1,'time')==owner['host_time_namespace'],'PID1 is not in recorded host time namespace')
    need(int(owner['init_host_pid'])>1 and stat_pid(1)['start_ticks_host']==str(owner['init_start_ticks_host']),'PID1 start identity differs')
    need(digest('/proc/1/exe')==owner['supervisor_exe_sha256'],'PID1 executable changed')
    script=Path(owner['supervisor_script_path']).resolve(strict=True)
    need(script.is_relative_to(BASE) and digest(script)==owner['supervisor_script_sha256'],'Supervisor script changed')
    argv=Path('/proc/1/cmdline').read_bytes().split(b'\0')
    need(os.fsencode(script) in argv and os.fsencode(context['instance']) in argv,'PID1 does not run the recorded instance/script')
    anchor=owner['host_root_identity']
    for path in ['/','/proc/self/root','/proc/1/root']:
        need(file_identity(path)==anchor,'Actual filesystem root differs from host anchor')
    need(os.readlink('/proc/self/root')=='/' and os.readlink('/proc/1/root')=='/','Chroot/pivot-root runtime is forbidden')
    group=Path(owner['app_cgroup_host_path']).resolve(strict=True)
    need(group.parent.parent==Path('/sys/fs/cgroup/system.slice') and group.name=='apps','Invalid application cgroup path')
    need(group.parent.name=='arch-m2m-native-'+context['instance'].name+'.service','Cgroup does not belong to this instance')
    need(file_identity(group)==owner['app_cgroup_identity'],'Application cgroup inode differs')
    events=dict(x.split() for x in (group/'cgroup.events').read_text().splitlines())
    need(events.get('frozen')=='1','Exact application cgroup is not frozen')
    cgname='0::/'+str(group.relative_to('/sys/fs/cgroup'))
    need(Path('/proc/self/cgroup').read_text().strip()!=cgname and Path('/proc/1/cgroup').read_text().strip()!=cgname,'Helper/supervisor may not be in the frozen app group')
    allowed={x['pid'] for x in owner['applications']}
    need({int(x) for x in (group/'cgroup.procs').read_text().split()}==allowed,'Frozen cgroup members differ from application allowlist')
    for app in owner['applications']:
        pid=app['pid'];need(pid>1 and app['host_pid']>1,'Invalid application PID')
        need(stat_pid(pid)['start_ticks_host']==str(app['start_ticks_host']),'Allowlisted application start identity differs')
        status=dict(x.split(':',1) for x in Path('/proc/%d/status'%pid).read_text().splitlines() if ':' in x)
        need(status['TracerPid'].strip()=='0','Application has an active tracer')
        need(ns(pid,'pid')==owner['pid_namespace'] and ns(pid,'mnt')==owner['mount_namespace'],'Application escaped owned PID/mount namespace')
        need(Path('/proc/%d/cgroup'%pid).read_text().strip()==cgname,'Application is not in the exact frozen cgroup')
    pid=entry['pid'];need(digest('/proc/%d/exe'%pid)==NANO_SHA,'Nano ELF differs')
    need(os.readlink('/proc/%d/exe'%pid)==entry['exe'],'Nano executable path differs')
    need(os.readlink('/proc/%d/root'%pid)=='/' and file_identity('/proc/%d/root'%pid)==anchor,'Nano does not use host root')
    need(os.fsencode(os.readlink('/proc/%d/cwd'%pid))==base64.b64decode(entry['cwd_b64'],validate=True),'Nano CWD differs from owner')
    need(len(list(Path('/proc/%d/task'%pid).iterdir()))==1,'Only the pinned single-thread Nano profile is supported')
    return group

class Memory:
    def __init__(self,pid,writable=False):
        self.pid=pid;self.fd=os.open('/proc/%d/mem'%pid,os.O_RDWR if writable else os.O_RDONLY);self.total=0
        self.maps=[]
        for line in Path('/proc/%d/maps'%pid).read_text().splitlines():
            f=line.split();lo,hi=(int(x,16) for x in f[0].split('-'));self.maps.append((lo,hi,f[1],f))
    def close(self):os.close(self.fd)
    def region(self,address,n,write=False):
        need(0<address<2**63 and 0<=n<=MAX_GRAPH,'Invalid native memory range')
        row=next((x for x in self.maps if x[0]<=address and address+n<=x[1]),None)
        need(row is not None and 'r' in row[2],'Native range not readable')
        if write:need('w' in row[2] and row[2].endswith('p'),'Stat cache is not private writable memory')
        return row
    def read(self,address,n):
        self.region(address,n);data=os.pread(self.fd,n,address);need(len(data)==n,'Short native read');return data
    def cstring(self,address,limit=MAX_STRING):
        if not address:return b''
        out=bytearray()
        while len(out)<=limit:
            row=self.region(address+len(out),1);n=min(4096-(address+len(out))%4096,row[1]-address-len(out),limit-len(out)+1)
            block=self.read(address+len(out),n);end=block.find(b'\0')
            if end>=0:out.extend(block[:end]);return bytes(out)
            out.extend(block)
        raise GuardError('Native string exceeds bound')
    def bias(self):
        st=os.stat('/proc/%d/exe'%self.pid)
        for lo,hi,perms,f in self.maps:
            dev=tuple(int(x,16) for x in f[3].split(':'))
            if f[2]=='00000000' and int(f[4])==st.st_ino and dev==(os.major(st.st_dev),os.minor(st.st_dev)):return lo
        raise GuardError('Pinned executable mapping absent')

def number(raw,field):return int.from_bytes(raw[field['offset']:field['offset']+field['size']],'little',signed=field.get('signed',False))
def decode_stat(raw,layout):
    result={}
    for name,f in layout['types']['stat']['fields'].items():
        if f['kind']=='struct':result[name]={k:number(raw[f['offset']:f['offset']+f['size']],mf) for k,mf in layout['types'][f['name']]['fields'].items()}
        elif name.startswith('__'):continue
        else:result[name]=number(raw,f)
    return result

def inspect(memory,layout):
    bias=memory.bias();root=int.from_bytes(memory.read(bias+layout['globals']['openfile']['address'],8),'little');need(root,'No active buffer')
    ot=layout['types']['openfilestruct'];raw=memory.read(root,ot['size']);fields=ot['fields'];filename=memory.cstring(number(raw,fields['filename']),4096);cache=number(raw,fields['statinfo']);need(cache,'Active buffer has no existing stat cache');memory.region(cache,144,write=True)
    stat_raw=memory.read(cache,144)
    h=hashlib.sha256();seen=set();queue=[('openfilestruct',root)];counts={};total=0
    clipboard=int.from_bytes(memory.read(bias+layout['globals']['cutbuffer']['address'],8),'little')
    if clipboard:queue.append(('linestruct',clipboard))
    def feed(data):
        nonlocal total
        total+=len(data);need(total<=MAX_GRAPH,'Editing graph exceeds memory bound');h.update(data)
    def disjoint(address,size):
        need(address+size<=cache or address>=cache+144,'Stat cache overlaps editing data')
    def string(address):
        if address:
            data=memory.cstring(address);disjoint(address,len(data)+1);feed(b'S'+struct.pack('<QQ',address,len(data))+data)
    while queue:
        kind,address=queue.pop()
        if not address or (kind,address) in seen:continue
        seen.add((kind,address));need(len(seen)<=MAX_NODES,'Editing graph exceeds node bound');counts[kind]=counts.get(kind,0)+1
        t=layout['types'][kind];disjoint(address,t['size']);raw=memory.read(address,t['size']);f=t['fields'];feed(kind.encode()+b'\0'+struct.pack('<Q',address)+raw)
        if kind=='openfilestruct':
            for n in ['filename','lock_filename','errormessage']:string(number(raw,f[n]))
            for n,k in [('next','openfilestruct'),('filetop','linestruct'),('undotop','undostruct')]:queue.append((k,number(raw,f[n])))
            ptr=number(raw,f['statinfo'])
            if ptr and ptr!=cache:
                disjoint(ptr,144);feed(b'other-stat'+struct.pack('<Q',ptr)+memory.read(ptr,144))
        elif kind=='linestruct':string(number(raw,f['data']));queue.append((kind,number(raw,f['next'])))
        elif kind=='undostruct':
            string(number(raw,f['strdata']))
            for n,k in [('next','undostruct'),('cutbuffer','linestruct'),('grouping','groupstruct')]:queue.append((k,number(raw,f[n])))
        elif kind=='groupstruct':
            queue.append((kind,number(raw,f['next'])));count=number(raw,f['bottom_line'])-number(raw,f['top_line'])+1;need(0<=count<=1000000,'Invalid indentation-group bounds')
            pointer=number(raw,f['indentations']);need(pointer or not count,'Missing indentation array')
            if count:disjoint(pointer,count*8)
            array=memory.read(pointer,count*8) if count else b'';feed(b'indentations'+array)
            for i in range(count):string(int.from_bytes(array[i*8:i*8+8],'little'))
    return {'filename':filename,'stat_address':cache,'stat_raw':stat_raw,'stat':decode_stat(stat_raw,layout),'editing_graph_sha256':h.hexdigest(),'object_counts':counts,'graph_bytes_hashed':total}

def source_cache_agrees(cached,snapshot):
    for name,key in [('st_dev','dev'),('st_ino','ino'),('st_mode','mode'),('st_uid','uid'),('st_gid','gid'),('st_size','bytes')]:
        need(cached[name]==snapshot[key],'Checkpoint cache/file disagreement: '+name)
    need(cached['st_mtim']['tv_sec']*1000000000+cached['st_mtim']['tv_nsec']==snapshot['mtime_ns'],'Checkpoint cache mtime was already stale')

def file_view(entry,filename,snapshot):
    need(filename==encoded_bytes(snapshot['filename']),'Original Nano filename bytes differ')
    cwd=base64.b64decode(entry['cwd_b64'],validate=True);name=os.fsdecode(filename)
    resolved=os.path.normpath(name if os.path.isabs(name) else os.path.join(os.fsdecode(cwd),name))
    need(os.path.isabs(resolved) and os.fsencode(resolved)==encoded_bytes(snapshot['resolved_path']),'Logical filename/CWD resolution differs')
    fd=os.open(resolved,os.O_RDONLY|os.O_NOATIME|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and 0<=before.st_size<=MAX_FILE,'Backing snapshot is not a bounded regular file')
        with os.fdopen(os.dup(fd),'rb') as stream:d=hashlib.file_digest(stream,'sha256').hexdigest()
        after=os.fstat(fd)
        for n in ['st_dev','st_ino','st_size','st_mode','st_uid','st_gid','st_mtime_ns','st_ctime_ns','st_atime_ns']:need(getattr(before,n)==getattr(after,n),'File changed while hashing')
        for n,k in [('st_size','bytes'),('st_mode','mode'),('st_uid','uid'),('st_gid','gid'),('st_mtime_ns','mtime_ns')]:need(getattr(after,n)==snapshot[k],'Backing file differs from checkpoint: '+n)
        need(d==snapshot['sha256'],'Backing file content differs from checkpoint')
        return fd,Path(resolved),after,d
    except BaseException:os.close(fd);raise

def replacement(old,st,layout):
    raw=bytearray(old)
    for n,f in layout['types']['stat']['fields'].items():
        if n.startswith('__'):continue
        if f['kind']=='struct':
            ns_value=getattr(st,n+'e_ns');values={'tv_sec':ns_value//1000000000,'tv_nsec':ns_value%1000000000}
            for member,mf in layout['types'][f['name']]['fields'].items():
                off=f['offset']+mf['offset'];raw[off:off+mf['size']]=values[member].to_bytes(mf['size'],'little',signed=mf.get('signed',False))
        else:raw[f['offset']:f['offset']+f['size']]=getattr(st,n).to_bytes(f['size'],'little',signed=f.get('signed',False))
    return bytes(raw)

def physical_identity(st):
    return {'dev':st.st_dev,'ino':st.st_ino,'mode':st.st_mode,'uid':st.st_uid,'gid':st.st_gid,'bytes':st.st_size,'mtime_ns':st.st_mtime_ns}

def pinned_receipt(path,expected_sha,ctx,entry,current,raw):
    need(path is not None and expected_sha is not None,'Repaired cache requires a pinned prior receipt')
    path=Path(path);need(not path.is_symlink(),'Receipt is a symlink');path=path.resolve(strict=True)
    need(path.parent==ctx['instance'] and digest(path)==expected_sha,'Prior receipt path/hash differs')
    st=path.stat();need(st.st_uid==0 and stat.S_IMODE(st.st_mode)&0o077==0,'Receipt is not private root-owned metadata')
    r=json.loads(path.read_text());need(r['schema']=='nano-host-stat-rebind-report-v1' and r['status']=='STAT_CACHE_REBOUND','Receipt is not a completed reconciliation')
    for k,v in [('owner_sha256',ctx['owner_sha256']),('snapshot_sha256',ctx['snapshot_sha256']),('pid',entry['pid']),('host_pid',entry['host_pid']),('start_ticks_host',entry['start_ticks_host']),('nano_elf_sha256',NANO_SHA),('minimal_layout_sha256',LAYOUT_SHA)]:
        need(r[k]==v,'Prior receipt identity differs: '+k)
    need(r['checkpoint_cache_consistency_verified'] and r['editing_graph_unchanged'] and r['memory_bytes_written']==144,'Prior receipt lacks required verification')
    need(r['current_file_identity']==physical_identity(current),'Current file identity differs from prior receipt')
    need(r['cached_stat_after_sha256']==hashlib.sha256(raw).hexdigest(),'Cache differs from prior verified readback')
    return expected_sha

def reconcile(owner_path,pid,snapshot_path=None,apply=False,prior_receipt=None,prior_receipt_sha256=None):
    owner,entry,layout,snapshot,ctx=load_profile(owner_path,pid,snapshot_path);guard(owner,entry,ctx)
    lock=None;memory=None;file_fd=None;written=0;before=None
    try:
        if apply:
            lock=os.open(ctx['instance']/'nano-stat-rebind.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600);fcntl.flock(lock,fcntl.LOCK_EX);guard(owner,entry,ctx)
        memory=Memory(pid,writable=apply);before=inspect(memory,layout)
        file_fd,path,st,file_hash=file_view(entry,before['filename'],snapshot)
        basis='checkpoint_snapshot';receipt_sha=None
        try:source_cache_agrees(before['stat'],snapshot)
        except GuardError:
            receipt_sha=pinned_receipt(prior_receipt,prior_receipt_sha256,ctx,entry,st,before['stat_raw']);basis='pinned_prior_receipt'
        need_rebind=(before['stat']['st_dev'],before['stat']['st_ino'])!=(st.st_dev,st.st_ino)
        changed=replacement(before['stat_raw'],st,layout) if need_rebind else before['stat_raw']
        guard(owner,entry,ctx);need(digest(ctx['snapshot_path'])==ctx['snapshot_sha256'],'Pinned snapshot changed')
        need(memory.read(before['stat_address'],144)==before['stat_raw'],'Stat cache changed before reconciliation')
        if apply and need_rebind:
            written=os.pwrite(memory.fd,changed,before['stat_address']);need(written==144,'Short stat-cache write')
            need(memory.read(before['stat_address'],144)==changed,'Stat-cache readback differs')
        after=inspect(memory,layout);guard(owner,entry,ctx)
        need(before['filename']==after['filename'] and before['editing_graph_sha256']==after['editing_graph_sha256'],'Filename, buffer, undo or other editing graph changed')
        need(after['stat_raw']==(changed if apply else before['stat_raw']),'Unexpected stat-cache change')
        last=os.fstat(file_fd);named=os.stat(path,follow_symlinks=False)
        for n in ['st_dev','st_ino','st_size','st_mode','st_uid','st_gid','st_mtime_ns','st_ctime_ns','st_atime_ns']:need(getattr(last,n)==getattr(st,n),'Backing file metadata changed during operation')
        need((named.st_dev,named.st_ino)==(st.st_dev,st.st_ino),'Backing pathname was replaced during operation')
        return {'schema':'nano-host-stat-rebind-report-v1','status':'STAT_CACHE_REBOUND' if apply and need_rebind else 'READ_ONLY_CHECK_PASS' if not apply else 'ALREADY_CURRENT_NO_WRITE',
                'pid':pid,'host_pid':entry['host_pid'],'start_ticks_host':entry['start_ticks_host'],'owner_sha256':ctx['owner_sha256'],'snapshot_sha256':ctx['snapshot_sha256'],
                'nano_elf_sha256':NANO_SHA,'minimal_layout_sha256':LAYOUT_SHA,'checkpoint_cache_consistency_verified':True,'cache_consistency_basis':basis,'prior_receipt_sha256':receipt_sha,'current_file_identity':physical_identity(st),'backing_file_equivalent':True,'file_sha256':file_hash,'file_bytes':st.st_size,
                'read_only':not apply,'would_change_identity':need_rebind,'memory_bytes_written':144 if apply and need_rebind else 0,'filesystem_content_or_metadata_written':False,
                'cached_stat_before_sha256':hashlib.sha256(before['stat_raw']).hexdigest(),'cached_stat_after_sha256':hashlib.sha256(after['stat_raw']).hexdigest(),
                'editing_graph_before_sha256':before['editing_graph_sha256'],'editing_graph_after_sha256':after['editing_graph_sha256'],'editing_graph_unchanged':True,
                'object_counts':before['object_counts'],'graph_bytes_hashed':before['graph_bytes_hashed'],'helper_host_time_namespace_verified':True,'all_app_memberships_and_frozen_group_verified':True}
    except BaseException as exc:
        rollback=False
        if written and memory is not None and before is not None:
            try:
                guard(owner,entry,ctx)
                rollback=os.pwrite(memory.fd,before['stat_raw'],before['stat_address'])==144 and memory.read(before['stat_address'],144)==before['stat_raw']
            except BaseException:pass
        setattr(exc,'stat_bytes_written',written);setattr(exc,'stat_rollback_verified',rollback);raise
    finally:
        if file_fd is not None:os.close(file_fd)
        if memory is not None:memory.close()
        if lock is not None:os.close(lock)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--owner',type=Path,required=True);p.add_argument('--pid',type=int,required=True);p.add_argument('--file-snapshot',type=Path);p.add_argument('--apply',action='store_true');p.add_argument('--report',type=Path);p.add_argument('--prior-receipt',type=Path);p.add_argument('--prior-receipt-sha256');a=p.parse_args()
    r=None
    try:
        need((a.prior_receipt is None)==(a.prior_receipt_sha256 is None),'Prior receipt and its trusted SHA must be provided together')
        if a.report:
            owner=json.loads(a.owner.read_text());instance=Path(owner['instance']).resolve(strict=True)
            need(a.report.parent.resolve(strict=True)==instance and not a.report.is_symlink(),'Report must be directly in owned instance')
            need(a.report.name not in {'owner.json','OWNER','config.private.json','runtime-report.json','init-host-identity.json'},'Report cannot overwrite runtime identity/control metadata')
            if a.prior_receipt is not None:need(a.report.resolve()!=a.prior_receipt.resolve(),'Report cannot overwrite its pinned prior receipt')
        r=reconcile(a.owner,a.pid,a.file_snapshot,a.apply,a.prior_receipt,a.prior_receipt_sha256)
        if a.report:
            fd=os.open(a.report,os.O_CREAT|os.O_TRUNC|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'w') as f:json.dump(r,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
        print(json.dumps(r,indent=2))
    except (GuardError,AssertionError,KeyError,ValueError,OSError) as exc:
        report={'status':'REPORT_FAILED_AFTER_VERIFIED_OPERATION' if r is not None else 'REFUSED','error_type':type(exc).__name__,
                'reason':os.strerror(exc.errno) if isinstance(exc,OSError) and exc.errno else str(exc),
                'stat_bytes_written':r['memory_bytes_written'] if r is not None else getattr(exc,'stat_bytes_written',0),
                'stat_rollback_verified':getattr(exc,'stat_rollback_verified',False)}
        if r is not None:report['verified_result']=r
        print(json.dumps(report),file=sys.stderr);raise SystemExit(2)
if __name__=='__main__':main()
