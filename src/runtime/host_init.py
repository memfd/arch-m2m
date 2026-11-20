#!/usr/bin/python3
"""Owned native Arch PID1 on the HOST filesystem, with private proc/devpts/tmp.

This supervisor never mounts a CentOS rootfs. Host /usr, /root, /home, /etc,
network, IPC and UTS remain the normal host resources, except explicitly listed
small data-file mounts. It restores only the validated checkpoint in its profile.
"""
import argparse,hashlib,json,os,re,signal,socket,stat,subprocess,sys,time,traceback
from pathlib import Path
BASE=Path('/srv/arch-m2m/native')
sys.path.insert(0, str(Path(__file__).resolve().parent))
import runtime_file_profile
def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def write(path,value):
    tmp=path.with_name(path.name+'.new');fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,'w') as f:json.dump(value,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    tmp.replace(path)
def stat_pid(pid):
    t=Path('/proc/%s/stat'%pid).read_text().rsplit(')',1)[1].split()
    return {'pid':pid,'ppid':int(t[1]),'pgid':int(t[2]),'sid':int(t[3]),'tty_nr':int(t[4]),'tpgid':int(t[5]),'start_ticks':t[19]}
def namespaces(pid):return {n:os.readlink('/proc/%s/ns/%s'%(pid,n)) for n in ['pid','mnt','net','uts','ipc','time']}
def reap():
    while True:
        try:
            pid,status=os.waitpid(-1,os.WNOHANG)
            if not pid:return
        except ChildProcessError:return

def mount_case_alias(command, logical, backing):
    """Expose the application's saved listener path inside this mount namespace."""
    assert logical.parent == Path('/work/cases/integration')
    assert re.fullmatch(r'case-[A-Za-z0-9_-]+', logical.name)
    assert logical.resolve(strict=False) == logical, 'Socket directory has a symlinked component'
    if not logical.exists():
        # Find the closest existing ancestor. Preserve its siblings (including
        # nested mounts), then create the missing branch only in a private tmpfs.
        parent = next(path for path in logical.parents if path.exists())
        assert parent.is_relative_to('/work') and parent.is_dir()
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            original = Path(f'/proc/{os.getpid()}/fd/{fd}')
            info = os.fstat(fd)
            options = f'mode={stat.S_IMODE(info.st_mode):o},uid={info.st_uid},gid={info.st_gid},nosuid,nodev'
            command(['/usr/bin/mount', '--no-mtab', '-t', 'tmpfs', '-o', options, 'tmpfs', str(parent)])
            for source in original.iterdir():
                target = parent / source.name
                if source.is_symlink():
                    target.symlink_to(os.readlink(source))
                elif source.is_dir():
                    target.mkdir()
                    command(['/usr/bin/mount', '--no-mtab', '--rbind', str(source), str(target)])
                else:
                    target.touch(exist_ok=False)
                    command(['/usr/bin/mount', '--no-mtab', '--bind', str(source), str(target)])
            logical.mkdir(mode=0o700, parents=True)
        finally:
            os.close(fd)
    assert logical.is_dir() and not logical.is_symlink()
    command(['/usr/bin/mount', '--no-mtab', '--bind', str(backing), str(logical)])

def early_ctty_profile(rows):
    bypid={int(r['pid']):r for r in rows};assert len(bypid)==len(rows) and 1 not in bypid
    sessions={}
    for row in rows:sessions.setdefault(int(row['sid']),[]).append(row)
    inherited=[]
    for sid,members in sessions.items():
        if len(members)<2:continue
        assert sid in bypid,'Incomplete controlling-terminal session graph'
        leader=bypid[sid];assert int(leader['tty_nr'])!=0,'Same-session children with no leader ctty are unsupported'
        assert all(int(r['tty_nr'])==int(leader['tty_nr']) for r in members),'Per-task ctty detachment is not represented by the image schema'
        inherited.append({'sid':sid,'tty_nr':leader['tty_nr'],'members':sorted(int(r['pid']) for r in members)})
    return {'status':'SUPPORTED_EARLY_CTTY_SESSION_GRAPH','sessions_with_inherited_ctty':inherited}

def main():
    p=argparse.ArgumentParser();p.add_argument('instance',type=Path);a=p.parse_args();instance=a.instance.resolve(strict=True)
    assert os.getuid()==0 and os.getpid()==1 and instance.parent==BASE/'instances'
    assert (BASE/'OWNER').read_text()=='arch-m2m-native-runtime-v1\n' and (instance/'OWNER').read_text()=='arch-m2m-native-instance-v1\n'
    os.umask(0o077);os.setsid();config=json.loads((instance/'config.private.json').read_text())
    processes=config.get('source_processes',config.get('processes'));assert isinstance(processes,list) and 0<len(processes)<=256
    expected={int(r['pid']) for r in processes};assert len(expected)==len(processes) and int(config['root_pid']) in expected and 1 not in expected
    assert all(int(r['ppid']) in expected for r in processes if int(r['pid'])!=int(config['root_pid'])),'Application subtree is incomplete'
    assert config.get('early_ctty') is True,'Validated early-ctty restore is required'
    ctty_profile=early_ctty_profile(processes)
    gate_path=Path(config['checkpoint'])/'validation-gate.json';assert sha(gate_path)==config['validation_gate_sha256']
    # Before replacing /proc, this view is the initial host PID/time view.
    init_host=int(next(x for x in Path('/proc/self/status').read_text().splitlines() if x.startswith('NSpid:')).split()[1]);assert init_host>1
    init_ticks=stat_pid('self')['start_ticks'];host_ns=namespaces('self')
    record={'schema':'arch-m2m-host-runtime-v1','status':'INITIALIZING','instance':str(instance),'init_host_pid':init_host,'init_start_ticks_host':init_ticks,'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'supervisor_script_path':str(Path(__file__).resolve()),'supervisor_script_sha256':sha(__file__),'supervisor_exe_sha256':sha('/proc/self/exe'),'root_path':'/','host_filesystem_used':True,'centos_rootfs_used':False,'commands':[]}
    write(instance/'init-host-identity.json',record)
    def save():write(instance/'runtime-report.json',record)
    def command(argv):
        record['commands'].append(argv);save();r=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True)
        if r.returncode:raise RuntimeError('Native namespace setup failed: '+argv[0]+'; '+r.stderr.decode(errors='replace')[:300])
    try:
        command(['/usr/bin/mount','--make-rprivate','/'])
        # No chroot/pivot_root. This is exactly the current host root filesystem.
        assert os.readlink('/proc/self/root')=='/'
        root_stat=os.stat('/')
        assert {'dev':root_stat.st_dev,'ino':root_stat.st_ino}==config['host_root_identity']
        record['host_root_identity']=config['host_root_identity']
        command(['/usr/bin/mount','-t','proc','-o','nosuid,nodev,noexec','proc','/proc'])
        command(['/usr/bin/mount','-t','devpts','-o','newinstance,gid=5,mode=620,ptmxmode=666,nosuid,noexec','devpts','/dev/pts'])
        if not os.path.samefile('/dev/ptmx','/dev/pts/ptmx'):
            command(['/usr/bin/mount','--bind','/dev/pts/ptmx','/dev/ptmx'])
        assert os.path.samefile('/dev/ptmx','/dev/pts/ptmx'),'Private ptmx does not match private devpts'
        command(['/usr/bin/mount','--bind',str(instance/'private/tmp'),'/tmp'])
        # Keep the original bootstrap socket/config pathname as a small private
        # bind. Its code dependencies are all the actual host Arch /usr files.
        mount_case_alias(command, Path(config['source_case_logical']), instance/'private/source-alias')
        for entry in config['data_mounts']:
            source=Path(entry['source']).resolve(strict=True);target=Path(entry['target'])
            assert source.is_relative_to(instance/'private') and target.is_absolute() and '..' not in target.parts
            assert sha(source)==entry['sha256'] and source.is_file() and target.is_file()
            command(['/usr/bin/mount','--bind',str(source),str(target)])
            if entry.get('readonly'):command(['/usr/bin/mount','-o','remount,bind,ro,nosuid,nodev',str(target)])
        for entry in config['required_files']:
            path=Path(entry['path']);s=path.stat();assert stat.S_IFMT(s.st_mode)==entry['type']
            if entry.get('sha256'):assert sha(path)==entry['sha256'],'Required Arch/data bytes differ: '+str(path)
            if entry.get('mode') is not None:assert stat.S_IMODE(s.st_mode)==entry['mode'],'Required file mode differs: '+str(path)
        group=Path(config['cgroup_host_path']);assert group.is_relative_to('/sys/fs/cgroup/system.slice') and group.name.startswith('arch-m2m-native-') and group.name.endswith('.service')
        app=group/'apps';app.mkdir();record['cgroup_path']=str(group);record['app_cgroup_host_path']=str(app)
        app_stat=app.stat();record['app_cgroup_identity']={'dev':app_stat.st_dev,'ino':app_stat.st_ino}
        record.update(pid_namespace=namespaces(1)['pid'],mount_namespace=namespaces(1)['mnt'],host_time_namespace=config['host_time_namespace'],early_ctty_source_profile=ctty_profile)
        assert (app/'cgroup.procs').read_text().strip()==''
        assert Path('/proc/self/cgroup').read_text().strip()!='0::/'+str(app.relative_to('/sys/fs/cgroup'))
        images=Path(config['checkpoint'])/'images'
        for name,entry in config['image_manifest'].items():
            assert '/' not in name;path=images/name;assert path.stat().st_size==entry['bytes'] and sha(path)==entry['sha256']
        runtime=Path(config['restore_criu_runtime']);assert runtime==BASE/'criu-runtime'
        runtime_file_profile.verify_pinned_criu(runtime)
        criu=runtime/'run-criu';assert sha(runtime/'bin/criu')==config['restore_criu_binary_sha256'];assert sha(criu)==config['restore_criu_launcher_sha256']
        hook=BASE/'runtime/host_restore_hook.py';assert hook.is_file() and os.access(hook,os.X_OK);hs=hook.stat();assert hs.st_uid==0 and not hs.st_mode&0o022
        # Keep the restore controller clear of source PIDs, including low-numbered roots.
        pidmax=int(Path('/proc/sys/kernel/pid_max').read_text());reserve=max(expected)+1024;assert reserve+4096<pidmax,'No reserved PID space for restore helpers'
        Path('/proc/sys/kernel/ns_last_pid').write_text(str(reserve)+'\n')
        args=[str(criu),'restore','--no-default-config','--images-dir',str(images),'--work-dir',str(instance),'--log-file','restore.private.log','-v4','--shell-job','--cpu-cap=all','--manage-cgroups=ignore','--restore-detached','--pidfile',str(instance/'restored.pid'),'--early-ctty','--action-script',str(hook)]
        if config.get('prevalidated_mode_differences'):args.append('--skip-file-rwx-check')
        record.update(status='RESTORING',restore_argv=args,restore_criu_binary_sha256=config['restore_criu_binary_sha256'],restore_criu_launcher_sha256=config['restore_criu_launcher_sha256'],restore_hook_sha256=sha(hook),dump_criu_binary_sha256=config.get('dump_criu_binary_sha256',config.get('criu_sha256')),controller_joined_apps=False);save()
        env=dict(os.environ,ARCH_M2M_NATIVE_INSTANCE=str(instance),ARCH_M2M_NATIVE_CONFIG_SHA256=sha(instance/'config.private.json'))
        with (instance/'restore-stdout.private.log').open('wb') as out:
            # Never put CRIU or its hook into the freezer they control.
            p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,start_new_session=True,env=env)
            rc=p.wait(timeout=180)
        record['restore_returncode']=rc;assert rc==0,'CRIU restore failed; see owned private restore log'
        assert int((instance/'restored.pid').read_text())==int(config['root_pid'])
        hook_report=json.loads((instance/'pre-resume-freeze.json').read_text());assert hook_report['status']=='OWNED_APPS_FREEZE_REQUESTED_BEFORE_RESUME' and hook_report['controller_outside_apps']
        end=time.monotonic()+15
        while dict(line.split() for line in (app/'cgroup.events').read_text().splitlines()).get('frozen')!='1':
            assert time.monotonic()<end,'Restored application cgroup did not freeze';time.sleep(.02)
        reap();app_pids={int(x) for x in (app/'cgroup.procs').read_text().split()};assert app_pids==expected
        record.update(applications_frozen=True,freeze_signal_free=True,pre_resume_hook_verified=True)
        rows=[]
        for source in processes:
            pid=source['pid'];actual=stat_pid(pid)
            for name in ['pid','ppid','pgid','sid','tty_nr','tpgid']:assert actual[name]==source[name]
            assert sha('/proc/%d/exe'%pid)==source['exe_sha256']
            assert os.readlink('/proc/%d/root'%pid)=='/'
            actual.update(exe=os.readlink('/proc/%d/exe'%pid),exe_sha256=source['exe_sha256']);rows.append(actual)
        root_pid=int(config['root_pid'])
        record.update(status='RESTORED_HOST_ARCH_RESOURCES_PASS',application_count=len(rows),applications=rows,pid_namespace=namespaces(1)['pid'],mount_namespace=namespaces(1)['mnt'],app_time_namespace=namespaces(root_pid)['time'],socket_logical=config['socket_logical'],server_inner_pid=root_pid,tmux_exe_sha256=sha('/proc/%d/exe'%root_pid),service_unit=config['service_unit'])
        record['network_namespace']=namespaces(root_pid)['net'];assert record['network_namespace']==config['host_network_namespace']
        record['host_network_shared']=True;record['hostname']=os.uname().nodename;save();write(instance/'ready.json',{'status':'READY_FROZEN','init_host_pid':init_host,'application_count':len(rows),'applications_frozen':True,'pre_resume_hook_verified':True})
        # Root/server host PID identities are finalized outside this namespace.
        while True:
            reap();time.sleep(.2)
    except BaseException as e:
        record.update(status='FAILED',error_type=type(e).__name__,error=str(e),traceback=traceback.format_exc());save();raise
if __name__=='__main__':main()
