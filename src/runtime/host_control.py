#!/usr/bin/python3
"""Prepare/start/status an isolated PID tree using the current Arch host root.

All mutable recovery material is in /srv/arch-m2m/native. Existing host files
are preserved; only explicitly recorded small data files receive private mounts.
This controller does not publish a default tmux wrapper or stop another runtime.
"""
import argparse,base64,fcntl,hashlib,json,os,re,shutil,stat,subprocess,sys,tempfile,time
from pathlib import Path
BASE=Path('/srv/arch-m2m/native');SCHEMA='arch-m2m-host-runtime-v1'
sys.path.insert(0,str(Path(__file__).resolve().parent))
import native_client,filesystem_bundle,snapshot_worker,save_guard,runtime_file_profile
CRIU_SHA=snapshot_worker.CRIU_SHA
def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(path):return json.loads(Path(path).read_text())
def write(path,value):
    tmp=path.with_name(path.name+'.new');fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,'w') as f:json.dump(value,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    tmp.replace(path)
def proc(pid):
    t=Path('/proc/%d/stat'%pid).read_text().rsplit(')',1)[1].split();return {'pid':pid,'start_ticks':t[19],'ppid':int(t[1])}
def run(args,**kw):return subprocess.run(args,check=True,**kw)
def name_(name):assert re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,45}',name);return name

def owned_base():
    assert os.readlink('/proc/self/ns/pid')==os.readlink('/proc/1/ns/pid') and os.readlink('/proc/self/ns/time')==os.readlink('/proc/1/ns/time') and len(Path('/proc/self/status').read_text().split('NSpid:',1)[1].splitlines()[0].split())==1, 'Controller must run in initial host PID/time view'
    assert os.readlink('/proc/1/exe')=='/usr/lib/systemd/systemd', 'Controller needs the initial Arch host systemd namespace'
    assert os.getuid()==0 and (BASE/'OWNER').read_text()=='arch-m2m-native-runtime-v1\n' and not BASE.is_symlink()

def ensure_dir(path,mode=0o700,uid=0,gid=0,created=None):
    path=Path(path);assert path.is_absolute() and '..' not in path.parts
    assert path.resolve(strict=False)==path, 'Directory has a symlinked ancestor'
    if path.exists():assert path.is_dir() and not path.is_symlink();return
    ensure_dir(path.parent,created=created)
    path.mkdir(mode=mode);os.chown(path,uid,gid);path.chmod(mode)
    if created is not None:created.append({'path':str(path),'kind':'directory','mode':oct(mode)})

def copy_file(source,target,entry=None):
    source=Path(source);target=Path(target);assert not target.exists() and not target.is_symlink()
    target.parent.mkdir(parents=True,mode=0o700,exist_ok=True);shutil.copy2(source,target)
    s=source.stat();os.chown(target,s.st_uid,s.st_gid);target.chmod(stat.S_IMODE(s.st_mode))
    if entry:
        os.chown(target,entry['uid'],entry['gid']);target.chmod(stat.S_IMODE(entry['mode']))
        if 'mtime_ns' in entry:os.utime(target,ns=(entry['mtime_ns'],entry['mtime_ns']))
        assert sha(target)==entry['sha256']

def project_filesystem(filesystem, private, alias, manifest):
    recorded = manifest['filesystem_inventory']
    version = manifest.get('filesystem_inventory_version', 1)
    tmp = {}
    for name, row in recorded.items():
        if Path(name).parts[:2] == ('fs', 'tmp'):
            item = dict(row)
            if 'hardlink_group' in item:
                item['hardlink_group'] = str(Path(item['hardlink_group']).relative_to('fs'))
            tmp[str(Path(name).relative_to('fs'))] = item
    filesystem_bundle.copy(filesystem / 'fs', private, ['tmp'], expected=tmp, version=version)
    nano_assets = [key for key in manifest['filesystem_asset_paths'] if Path(key).parts[0] == 'nano']
    if nano_assets:
        nano = {k: row for k, row in recorded.items() if Path(k).parts[0] == 'nano'}
        filesystem_bundle.copy(filesystem, alias, nano_assets, expected=nano, version=version)


def prepare(checkpoint,name):
    owned_base();checkpoint=Path(checkpoint).resolve(strict=True);assert checkpoint.parent==BASE/'checkpoints'
    manifest=verify_checkpoint(checkpoint);gate=read(checkpoint/'validation-gate.json')
    name=name_(name);instance=BASE/'instances'/name;instance.mkdir(mode=0o700);(instance/'OWNER').write_text('arch-m2m-native-instance-v1\n');(instance/'OWNER').chmod(0o600)
    private=instance/'private';private.mkdir(mode=0o700);created=[];data_mounts=[];mode_diffs=[]
    # Match source native code with the actually installed Arch executables/DSOs.
    required=[]
    for entry in manifest['runtime_file_profile']['files'].values():
        path=Path(entry['path']);assert path.is_file() and not str(path).endswith(' (deleted)')
        if entry['elf']:
            assert str(path).startswith('/usr/') and sha(path)==entry['sha256'],'Install the exact required Arch package first: '+str(path)
        elif sha(path)!=entry['sha256']:
            saved=checkpoint/'mapped-data'/str(path).lstrip('/');assert sha(saved)==entry['sha256']
            local=private/'mapped-data'/str(path).lstrip('/');copy_file(saved,local,entry)
            data_mounts.append({'source':str(local),'target':str(path),'sha256':entry['sha256'],'readonly':True,'kind':'exact_Arch_generated_mapped_data'})
        actual_mode=stat.S_IMODE(path.stat().st_mode)
        # Code and generated mappings keep their captured file modes.
        assert actual_mode==entry['mode'],'Required mapped file mode differs: '+str(path)
        required.append({k:entry[k] for k in ['path','type','mode','sha256']})
    for row in manifest['source_processes']:
        cwd=Path(os.fsdecode(base64.b64decode(row['cwd_b64'],validate=True)))
        assert cwd==Path('/') or cwd==Path('/root') or cwd.is_relative_to('/root') or cwd==Path('/home') or cwd.is_relative_to('/home')
        ensure_dir(cwd,row['cwd_mode'],row['cwd_uid'],row['cwd_gid'],created)
        actual=stat.S_IMODE(cwd.stat().st_mode)
        if actual!=row['cwd_mode']:mode_diffs.append({'path':str(cwd),'saved':row['cwd_mode'],'current':actual,'reason':'Use the current host directory permissions; root-owned process tree remains privileged'})
    actual_root=stat.S_IMODE(Path('/').stat().st_mode);saved_root=manifest['filesystem_root_profile']['mode']
    if actual_root!=saved_root:mode_diffs.append({'path':'/','saved':saved_root,'current':actual_root,'reason':'Current host root permissions retained'})
    assert sha(BASE/'runtime/nano_stat_rebind.py')=='acf623f2240429fa3e9aaf593adb2918e4ef1973a35fb2117429da4e8a55e371'
    assert sha(BASE/'runtime/nano93-stat-layout.json')=='aa279cf87e5368de391a0db429f2b160473c22f1ac56e7ae98d60b5d494b2785'
    source=Path(manifest['source_case']);assert source.parent==Path('/work/cases/integration') and re.fullmatch(r'case-[A-Za-z0-9_-]+',source.name)
    # The socket pathname is application state. Supply it in the new mount
    # namespace without creating any host-side case directory or owner marker.
    ensure_dir(Path('/work'),created=created)
    alias=private/'source-alias';alias.mkdir(mode=0o700)
    filesystem=checkpoint/'filesystem';assert filesystem.is_dir()
    project_filesystem(filesystem, private, alias, manifest)
    history_paths={x['logical'] for x in manifest.get('projection_profile',{}).get('histories',[])} or {'/root/.bash_history'}

    # Materialize only the saved small user files in private storage, then bind
    # them at the same logical names. Never overwrite current host file content.
    for relative,entry in manifest['filesystem_inventory'].items():
        parts=Path(relative).parts
        assert '..' not in parts
        if len(parts)<3 or parts[:2] not in [('fs','root'),('fs','home')] or entry['kind']!='regular':continue
        logical=Path('/')/Path(*parts[1:]);local=private/'user-files'/str(logical).lstrip('/');copy_file(filesystem/relative,local,entry)
        ensure_dir(logical.parent,created=created)
        assert not logical.is_symlink(),'A user-file symlink needs an explicit projection decision'
        existed=logical.exists()
        if existed:assert logical.is_file()
        else:
            # A new file is useful outside the namespace as well. Its private
            # instance copy remains independent of immutable checkpoint data.
            fd=os.open(logical,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as out, local.open('rb') as src:shutil.copyfileobj(src,out);out.flush();os.fsync(out.fileno())
            os.chown(logical,entry['uid'],entry['gid']);logical.chmod(stat.S_IMODE(entry['mode']));os.utime(logical,ns=(entry['mtime_ns'],entry['mtime_ns']))
            created.append({'path':str(logical),'kind':'new_saved_user_file','sha256':entry['sha256']})
        # The saved shared history remains separate from the current Arch host
        # history. New or identical editor files live directly on the host FS.
        # A conflicting existing workfile is protected by an explicit private
        # file mount instead of being overwritten by the restored old buffer.
        current=logical.stat()
        identical=(sha(logical)==entry['sha256'] and current.st_mode==entry['mode'] and current.st_uid==entry['uid'] and current.st_gid==entry['gid'] and current.st_mtime_ns==entry['mtime_ns'])
        if True:  # Every saved mutable file gets an independent private projection.
            data_mounts.append({'source':str(local),'target':str(logical),'sha256':entry['sha256'],'readonly':False,'kind':'saved_history' if str(logical) in history_paths else 'private_editor_backing_file','host_file_existed':existed,'host_file_sha256_preserved':sha(logical)})
    prepared=alias/'nano/prepare-report.private.json'
    if prepared.exists() and read(prepared).get('private_system_nanorc_binding'):
        config=alias/'nano/configs/root.rc';assert config.is_file()
        data_mounts.append({'source':str(config),'target':'/etc/nanorc','sha256':sha(config),'readonly':True,'kind':'preserved_editor_configuration'})
    unit='arch-m2m-native-'+name+'.service'
    config={'schema':SCHEMA,'instance':str(instance),'checkpoint':str(checkpoint),'validation_gate_sha256':sha(checkpoint/'validation-gate.json'),'manifest_sha256':sha(checkpoint/'manifest.private.json'),'source_case_logical':str(source),'socket_logical':str(source/'server.sock'),'root_pid':manifest.get('root_pid',1974),'source_processes':manifest['source_processes'],'processes':manifest['source_processes'],'image_manifest':manifest['image_manifest'],'dump_criu_binary_sha256':manifest['criu_binary_sha256'],'restore_criu_runtime':str(BASE/'criu-runtime'),'restore_criu_binary_sha256':CRIU_SHA,'restore_criu_launcher_sha256':sha(BASE/'criu-runtime/run-criu'),'early_ctty':True,'required_files':required,'data_mounts':data_mounts,'prevalidated_mode_differences':mode_diffs,'service_unit':unit,'cgroup_host_path':'/sys/fs/cgroup/system.slice/'+unit,'host_network_namespace':os.readlink('/proc/self/ns/net'),'host_time_namespace':os.readlink('/proc/self/ns/time'),'created_host_entries':created}
    host_root=Path('/').stat();config['host_root_identity']={'dev':host_root.st_dev,'ino':host_root.st_ino}
    config['early_ctty_source_profile']=source_ctty(manifest['source_processes'])
    config['nano_snapshots']=manifest.get('projection_profile',{}).get('nano_snapshots',[{'pid':1039482,'snapshot_relative':'nano/file-expected.private.json'}] if (filesystem/'nano/file-expected.private.json').exists() else [])
    config['operation_lock']=str(instance/'runtime.lock')
    (instance/'runtime.lock').touch(mode=0o600,exist_ok=False)
    write(instance/'config.private.json',config);write(instance/'preparation-report.json',{'status':'PREPARED_NOT_STARTED','instance':str(instance),'service_unit':unit,'private_data_mounts':len(data_mounts),'host_entries_created':len(created),'existing_host_files_overwritten':False,'rootfs_or_source_libraries_copied':False,'mode_differences':mode_diffs})
    print(json.dumps({'status':'PREPARED_NOT_STARTED','instance':str(instance),'data_mounts':len(data_mounts),'existing_host_files_overwritten':False}))

def start(name):
    owned_base();instance=BASE/'instances'/name_(name);assert (instance/'OWNER').read_text()=='arch-m2m-native-instance-v1\n'
    cfg=read(instance/'config.private.json');verify_checkpoint(cfg['checkpoint']);assert sha(Path(cfg['checkpoint'])/'manifest.private.json')==cfg['manifest_sha256'];unit=cfg['service_unit'];assert unit=='arch-m2m-native-'+name+'.service'
    assert not (instance/'ready.json').exists() and not (instance/'owner.json').exists()
    template=BASE/'runtime/host_init.py';supervisor=BASE/'runtime'/('host_init-'+sha(template)+'.py')
    if supervisor.exists():assert sha(supervisor)==sha(template) and not supervisor.is_symlink()
    else:
        fd=os.open(supervisor,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as out:out.write(template.read_bytes());out.flush();os.fsync(out.fileno())
        assert sha(supervisor)==sha(template)
    run(['/usr/bin/systemd-run','--unit='+unit.removesuffix('.service'),'--collect','--service-type=exec','--property=Delegate=yes','--property=KillMode=mixed','--property=TimeoutStopSec=5s','--property=MemoryMax=2G','/usr/bin/unshare','--mount','--pid','--fork','--kill-child=SIGKILL','/usr/bin/python3','-B',str(supervisor),str(instance)],capture_output=True)
    end=time.monotonic()+200
    while not (instance/'ready.json').exists():
        result=subprocess.run(['/usr/bin/systemctl','show',unit,'--property=ActiveState','--value'],capture_output=True,text=True)
        if result.stdout.strip() not in ['active','activating']:raise RuntimeError('Owned host runtime failed; see instance logs')
        if time.monotonic()>end:
            run(['/usr/bin/systemctl','stop',unit],capture_output=True);raise TimeoutError('Only the newly owned runtime was stopped after readiness timeout')
        time.sleep(.1)
    owner=read(instance/'runtime-report.json');assert read(instance/'ready.json')['status']=='READY_FROZEN';init=owner['init_host_pid'];assert proc(init)['start_ticks']==owner['init_start_ticks_host'] and os.readlink('/proc/%d/root'%init)=='/'
    assert os.readlink('/proc/%d/ns/pid'%init)==owner['pid_namespace'];assert sha('/proc/%d/exe'%init)==owner['supervisor_exe_sha256']
    roles={x['pid']:x for x in owner['applications']};matched={}
    group=Path(owner['app_cgroup_host_path'])
    for text in (group/'cgroup.procs').read_text().split():
        host=int(text);status=Path('/proc/%d/status'%host).read_text();numbers=next(x for x in status.splitlines() if x.startswith('NSpid:')).split()[1:];inner=int(numbers[-1]);assert inner in roles
        assert os.readlink('/proc/%d/ns/pid'%host)==owner['pid_namespace'];assert sha('/proc/%d/exe'%host)==roles[inner]['exe_sha256'];matched[inner]={**roles[inner],'host_pid':host,'start_ticks_host':proc(host)['start_ticks'],'cwd_b64':base64.b64encode(os.fsencode(os.readlink('/proc/%d/cwd'%host))).decode()}
    assert set(matched)==set(roles)
    owner.update(applications=[matched[x] for x in sorted(matched)],server_host_pid=matched[cfg['root_pid']]['host_pid'],server_start_ticks_host=matched[cfg['root_pid']]['start_ticks_host'],host_time_namespace=cfg['host_time_namespace'],config_sha256=sha(instance/'config.private.json'),operation_lock=str(instance/'runtime.lock'),status='HOST_ARCH_RESTORED_PENDING_SEMANTIC_VERIFICATION')
    nano=BASE/'runtime/nano-profile.json'
    if nano.exists():owner['nano_profile']=read(nano)
    else:owner['nano_profile']={'elf_sha256':snapshot_worker.NANO_SHA,'layout_path':str(BASE/'runtime/nano93-stat-layout.json'),'layout_sha256':'aa279cf87e5368de391a0db429f2b160473c22f1ac56e7ae98d60b5d494b2785'}
    owner['file_snapshots']=[]
    for spec in cfg['nano_snapshots']:
        fingerprint=instance/'private/source-alias'/spec['snapshot_relative'];assert fingerprint.is_file()
        owner['file_snapshots'].append({'pid':spec['pid'],'path':str(fingerprint),'sha256':sha(fingerprint)})
    write(instance/'owner.json',owner)
    finish_frozen_start(instance,owner)
    print(json.dumps({'status':'HOST_ARCH_RESTORED_RUNNING','instance':str(instance),'application_count':len(matched),'host_filesystem_used':True,'host_network_shared':True}))

def source_ctty(rows):
    bypid={r['pid']:r for r in rows};members=[]
    for sid in {r['sid'] for r in rows}:
        same=[r for r in rows if r['sid']==sid]
        if len(same)>1:assert sid in bypid and bypid[sid]['tty_nr'] and all(r['tty_nr']==bypid[sid]['tty_nr'] for r in same),'Same-session descendants need a proven nonzero leader ctty'
    for r in rows:
        leader=bypid.get(r['sid'])
        if not r['tty_nr']:
            assert not leader or not leader['tty_nr'], 'Same-session member has no controlling tty; early-ctty unsupported'
            continue
        assert leader and leader['sid']==leader['pid'] and leader['tty_nr']==r['tty_nr'], 'Internal ctty leader absent/mismatched'
        members.append({k:r[k] for k in ['pid','sid','tty_nr']})
    return {'status':'SOURCE_EACH_SESSION_MEMBER_CTTY_PROVEN','members':members,'schema_lacks_per_task_tty_nr':True}

def verify_mapped_backups(checkpoint, files):
    """Validate the whole saved non-ELF set independently of the installed host."""
    root = checkpoint / 'mapped-data'
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError('Invalid mapped-data directory')
    expected = {}
    for name, entry in files.items():
        logical = Path(name)
        if not logical.is_absolute() or '..' in logical.parts or name != str(logical) or entry['path'] != name:
            raise ValueError('Invalid mapped-file path')
        if not entry['elf']:
            expected[root / logical.relative_to('/')] = entry
    actual = set()
    for directory, dirs, names in os.walk(root, followlinks=False):
        for name in dirs:
            if (Path(directory) / name).is_symlink():
                raise ValueError('Symlink in saved mapped-data')
        actual.update(Path(directory) / name for name in names)
    if actual != set(expected):
        raise ValueError('Saved mapped-data membership differs from checkpoint')
    for path, entry in expected.items():
        if path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError('Invalid saved mapped-data entry: ' + str(path))
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_size) !=
                    (entry['mode'], entry['uid'], entry['gid'], entry['bytes']) or
                    hashlib.file_digest(stream, 'sha256').hexdigest() != entry['sha256']):
                raise ValueError('Saved mapped-data content or metadata differs: ' + str(path))


# Historical source closures are data. The reader checks their historical pins
# separately from the currently installed toolkit and never executes them.
PREVIOUS_TOOLKITS = {
    '66a6525b50aac01167e109cc9dc41ac293f94d39c5e8909b795f0e753581402c',  # 0.3.0
    'bd980c13b173cdbc2377feedb78a742635defa64e82f2cf1b7c0c3c616115140',  # 0.4.0
}


def verify_toolkit_revision(checkpoint, manifest, gate_status):
    installed = read(BASE / 'initialization.json')['runtime_sources']
    if set(installed) != set(snapshot_worker.TOOLKIT_FILES):
        raise ValueError('Initialized native toolkit membership differs')
    for name, digest in installed.items():
        path = BASE / 'runtime' / name
        if not path.is_file() or path.is_symlink() or sha(path) != digest:
            raise ValueError('Initialized native toolkit changed: ' + name)
    archived = manifest.get('toolkit_profile', {})
    if 'toolkit_bundle_schema' not in manifest:
        if archived or gate_status != 'FULL47_NATIVE_STATE_AND_ROUNDTRIP_VERIFIED':
            raise ValueError('Only the qualified seed may omit the captured toolkit')
        return
    if manifest['toolkit_bundle_schema'] != 'arch-m2m-native-toolkit-v1':
        raise ValueError('Unsupported native toolkit schema')
    signature = hashlib.sha256(json.dumps(archived, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if archived != installed and signature not in PREVIOUS_TOOLKITS:
        raise ValueError('Unsupported checkpoint toolkit revision')
    toolkit = checkpoint / 'toolkit'
    if toolkit.is_symlink() or not toolkit.is_dir() or {p.name for p in toolkit.iterdir()} != set(archived):
        raise ValueError('Captured toolkit membership changed')
    for name, digest in archived.items():
        path = toolkit / name
        if not path.is_file() or path.is_symlink() or sha(path) != digest:
            raise ValueError('Captured toolkit bytes changed: ' + name)


def check_link_domains(inventory):
    """A bind projection may preserve only links wholly contained in that tree."""
    domains = {}
    for name, entry in inventory.items():
        group = entry.get('hardlink_group')
        if group is None:
            continue
        parts = Path(name).parts
        if parts[:2] == ('fs', 'tmp'):
            domain = 'tmp'
        elif parts[:1] == ('nano',):
            domain = 'nano'
        else:
            raise ValueError('Hardlinked user files require another projection')
        if domains.setdefault(group, domain) != domain:
            raise ValueError('Hardlink crosses native projection roots')


def verify_histories(manifest):
    profile = manifest.get('projection_profile', {})
    if profile.get('absent_histfiles'):
        raise ValueError('Checkpoint contains a configured absent HISTFILE without a private file projection')
    for history in profile.get('histories', []):
        name = Path(history['logical'])
        if not name.is_absolute() or '..' in name.parts:
            raise ValueError('Invalid native HISTFILE path')
        key = 'fs/' + str(name.relative_to('/'))
        if manifest['filesystem_inventory'].get(key, {}).get('kind') != 'regular':
            raise ValueError('Configured HISTFILE has no captured regular file')


def verify_checkpoint(checkpoint, *, capability_parent=False):
    owned_base();checkpoint=Path(checkpoint).resolve(strict=True);assert checkpoint.parent==BASE/'checkpoints'
    manifest=read(checkpoint/'manifest.private.json');gate=read(checkpoint/'validation-gate.json')
    assert manifest['schema']=='arch-m2m-native-checkpoint-v1', 'Unexpected native checkpoint format'
    assert manifest['runtime_file_profile']['schema']=='arch-m2m-native-application-file-profile-v1', 'Unexpected mapped-file profile'
    assert manifest['status']=='DUMPED_LEAVE_RUNNING' and 1<len(manifest['source_processes'])<=256 and len(manifest['source_processes'])==manifest['application_count']
    assert gate['status'] in ['FULL47_NATIVE_STATE_AND_ROUNDTRIP_VERIFIED','VERIFIED_NATIVE_RUNTIME_CAPABILITY_INHERITED']
    assert gate.get('production_ready') is True and gate.get('readline_first_command_roundtrip_verified') is True and gate['manifest_sha256']==sha(checkpoint/'manifest.private.json')
    if gate['status']=='VERIFIED_NATIVE_RUNTIME_CAPABILITY_INHERITED':
        parents=[]
        for p in (BASE/'checkpoints').iterdir():
            if p.is_dir() and (p/'manifest.private.json').is_file() and sha(p/'manifest.private.json')==gate['capability_parent_manifest_sha256']:parents.append(p)
        assert len(parents)==1 and parents[0]!=checkpoint,'Capability parent missing or ambiguous'
        assert sha(parents[0]/'validation-gate.json')==gate['capability_validation_gate_sha256'];verify_checkpoint(parents[0], capability_parent=True)
    assert set(p.name for p in (checkpoint/'images').iterdir())==set(manifest['image_manifest'])
    for filename,entry in manifest['image_manifest'].items():
        assert '/' not in filename and filename not in ['.','..'];p=checkpoint/'images'/filename
        assert p.is_file() and not p.is_symlink() and p.stat().st_size==entry['bytes'] and sha(p)==entry['sha256']
    for relative in manifest['filesystem_asset_paths']:
        assert isinstance(relative,str) and not Path(relative).is_absolute() and '..' not in Path(relative).parts, 'Unsafe filesystem asset path'
    if not capability_parent:
        # Older capability parents prove a lineage; their files are never mounted
        # or restored when the selected descendant has its own safe projections.
        verify_histories(manifest)
    inventory=filesystem_bundle.inventory(checkpoint/'filesystem',manifest['filesystem_asset_paths'],
                                          version=manifest.get('filesystem_inventory_version', 1))
    check_link_domains(inventory)
    assert inventory==manifest['filesystem_inventory'],'Filesystem content or metadata differs from immutable checkpoint'
    verify_mapped_backups(checkpoint, manifest['runtime_file_profile']['files'])
    for e in manifest['runtime_file_profile']['files'].values():
        path=Path(e['path']);assert path.is_file()
        assert stat.S_IMODE(path.stat().st_mode)==e['mode']
        if e['elf']:assert path.is_relative_to('/usr') and sha(path)==e['sha256'],'Installed application/DSO differs'
    for e in gate.get('evidence_files',gate.get('evidence',[])):
        rel=e.get('path',e.get('relative_path'));assert rel is not None and not Path(rel).is_absolute() and '..' not in Path(rel).parts
        assert sha(checkpoint/rel)==e['sha256']
    verify_toolkit_revision(checkpoint, manifest, gate['status'])
    source_ctty(manifest['source_processes']);runtime=BASE/'criu-runtime'
    runtime_file_profile.verify_pinned_criu(runtime)
    package=run(['/usr/bin/python3','-I',str(BASE/'runtime/package_manifest.py')],input=json.dumps({'paths':[p for p,e in manifest['runtime_file_profile']['files'].items() if e['elf']]}),capture_output=True,text=True)
    assert read_json_text(package.stdout)['status']=='ALL_INSTALLED_MTREE_MATCH'
    verification_root=BASE/'verifications';verification_root.mkdir(mode=0o700,exist_ok=True)
    work=Path(tempfile.mkdtemp(prefix='verify-',dir=verification_root));work.chmod(0o700)
    cpu=run([str(runtime/'run-criu'),'cpuinfo','check','--no-default-config','--images-dir',str(checkpoint/'images'),'--work-dir',str(work),'--log-file','cpu.private.log','--cpu-cap=all'],capture_output=True)
    write(work/'report.json',{'status':'CHECKPOINT_VERIFIED','checkpoint':str(checkpoint),'manifest_sha256':sha(checkpoint/'manifest.private.json'),'image_count':len(manifest['image_manifest']),'filesystem_entries':len(inventory),'cpu_check_returncode':cpu.returncode,'package_profile':read_json_text(package.stdout),'criu_sha256':CRIU_SHA})
    return manifest

def read_json_text(s):return json.loads(s)
def enter_command(pin,args,*,save_lease=None,**kwargs):
    pin._check_processes();pin.alive();fds=[pin.ns['mnt'],pin.ns['pid'],pin.rootfd]
    kwargs.update(save_lease.child_options(fds) if save_lease else {'pass_fds': fds})
    return subprocess.run(['/usr/bin/nsenter','--mount=/proc/self/fd/'+str(fds[0]),'--pid=/proc/self/fd/'+str(fds[1]),'--root=/proc/self/fd/'+str(fds[2]),'--wd=/','--',*args],check=True,**kwargs)

def exclusive(pin):
    lock=Path(pin.owner['operation_lock']);identity=lock.stat()
    matches=[fd for fd in pin.fds if os.fstat(fd).st_dev==identity.st_dev and os.fstat(fd).st_ino==identity.st_ino]
    assert len(matches)==1
    try:fcntl.flock(matches[0],fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:raise RuntimeError('An owned native client is active; detach it before save')

def freeze(group,value):
    (group/'cgroup.freeze').write_text(str(value));deadline=time.monotonic()+5
    while ('frozen '+str(value)) not in (group/'cgroup.events').read_text():
        if time.monotonic()>deadline:raise TimeoutError('Owned cgroup freezer did not settle')
        time.sleep(.01)

def dynamic_owner(pin):
    owner=dict(pin.owner);group=Path(owner['app_cgroup_host_path']);hosts={int(x) for x in (group/'cgroup.procs').read_text().split()};assert 1<len(hosts)<=256
    assert not list(group.glob('*/cgroup.procs')),'Nested application cgroups require explicit support'
    rows=[];server=owner['server_host_pid']
    for host in sorted(hosts):
        before=proc(host);f=native_client.status_fields(host);inner=int(f['NSpid'].split()[-1]);exe=os.readlink('/proc/%d/exe'%host)
        assert f['TracerPid'].strip()=='0' and exe in snapshot_worker.ROLES and sha('/proc/%d/exe'%host)==snapshot_worker.ROLES[exe],'Unsupported app or active tracer'
        assert os.readlink('/proc/%d/ns/pid'%host)==owner['pid_namespace'] and os.readlink('/proc/%d/ns/mnt'%host)==owner['mount_namespace']
        assert before['ppid']==owner['init_host_pid'] if host==server else before['ppid'] in hosts,'Application parent outside tree'
        rows.append({'pid':inner,'host_pid':host,'start_ticks_host':before['start_ticks'],'exe':exe,'exe_sha256':snapshot_worker.ROLES[exe],'cwd_b64':base64.b64encode(os.fsencode(os.readlink('/proc/%d/cwd'%host))).decode()})
        assert proc(host)==before
    # Detect a task that left the apps cgroup but still descends from our tree.
    all_parents={}
    for p in Path('/proc').iterdir():
        if p.name.isdecimal():
            try:all_parents[int(p.name)]=proc(int(p.name))['ppid']
            except (OSError,ValueError,IndexError):pass
    children={server};changed=True
    while changed:
        expanded=children|{pid for pid,parent in all_parents.items() if parent in children};changed=expanded!=children;children=expanded
    assert children==hosts,'Application descendant escaped owned cgroup'
    owner['applications']=rows;owner['origin_owner_sha256']=sha(Path(owner['instance'])/'owner.json');return owner

def await_restored_idle(pin,instance,group):
    """Allow only this new restore to re-enter its saved blocking syscalls.

    Every attempt ends frozen. Only the known syscall-boundary race is retried;
    changed resources, invalid native state, and helper defects fail immediately.
    """
    report=instance/'post-thaw-resource-report.private.json';attempts=[]
    retryable={
        'Bash is not at a native Readline input boundary',
        'Bash is not in a native foreground child wait',
    }
    for attempt,delay in enumerate([.1,.2,.4,.5,.5],1):
        freeze(group,0);time.sleep(delay);freeze(group,1)
        try:
            enter_command(pin,['/usr/bin/python3','-I',str(BASE/'runtime/snapshot_worker.py'),'--owner',str(instance/'restore-resource-owner.private.json'),'--report',str(report)],capture_output=True,timeout=30)
        except subprocess.CalledProcessError:
            failure=read(report) if report.is_file() else {}
            if failure.get('status')!='FAIL' or failure.get('error_type')!='RuntimeError' or failure.get('error') not in retryable:raise
            attempts.append({'attempt':attempt,'status':'NOT_YET_AT_BLOCKING_SYSCALL'})
        else:
            audited=read(report)
            assert audited['status']=='PASS' and audited['bash_admission']['status']=='BOUNDED_NATIVE_BASH_ADMISSION_PASS' and audited['bash_admission']['pre_resume_phase'] is False
            attempts.append({'attempt':attempt,'status':'STRICT_IDLE_ADMISSION_PASS'})
            write(instance/'post-thaw-readiness.json',{'status':'STRICT_IDLE_ADMISSION_PASS','attempts':attempts,'application_cgroup_frozen':True})
            return
    write(instance/'post-thaw-readiness.json',{'status':'STRICT_IDLE_ADMISSION_TIMEOUT','attempts':attempts,'application_cgroup_frozen':True})
    raise RuntimeError('Restored Bash did not reach its saved input/wait boundary; instance remains frozen; see '+str(report))

def compare_restored_resources(source_rows,restored_rows):
    differences=[];normalizations=[];actual={r['pid']:r for r in restored_rows}
    for row in source_rows:
        restored=actual[row['pid']]
        for key in ['pid','ppid','pgid','sid','tty_nr','tpgid','exe_sha256','cwd_b64','nice','rlimits','scheduler','sched_priority','oom_score_adj','fds','credentials']:
            if key not in row:continue
            expected=row[key];value=restored.get(key)
            if key=='fds' and isinstance(value,dict):
                value={fd:dict(record) for fd,record in value.items()}
                for fd,old in expected.items():
                    new=value.get(fd,{})
                    # TIOCGPTPEER can create a slave without O_LARGEFILE;
                    # the x86_64 open() used by restore adds that inert PTY bit.
                    # Keep both raw reports and compare every other flag/field.
                    if (old.get('flags',0)&0x8000==0 and new.get('flags')==old.get('flags',0)|0x8000
                            and old.get('mode')==new.get('mode') and stat.S_ISCHR(old.get('mode',0))
                            and old.get('rdev')==new.get('rdev') and old.get('target')==new.get('target')
                            and re.fullmatch(r'/dev/pts/[0-9]+',old.get('target',''))
                            and isinstance(old.get('tty'),dict) and isinstance(new.get('tty'),dict)):
                        normalizations.append({'pid':row['pid'],'fd':fd,'source_flags':old['flags'],'restored_flags':new['flags'],'ignored_bit':0x8000,'reason':'O_LARGEFILE added by open on the same PTY slave; no file-size semantics on a terminal'})
                        new['flags']=old['flags']
            if expected!=value:differences.append({'pid':row['pid'],'field':key})
    return differences,normalizations

def finish_frozen_start(instance,owner):
    pin=native_client.PinnedRuntime(instance/'owner.json');group=None;activated=False
    try:
        exclusive(pin)
        assert read(instance/'ready.json')['status']=='READY_FROZEN' and not (instance/'activation-report.json').exists(),'Only a new, not-yet-activated restore may enter frozen-start validation'
        candidate=Path(owner['app_cgroup_host_path']);assert 'frozen 1' in (candidate/'cgroup.events').read_text()
        group=candidate
        for spec in owner['file_snapshots']:
            report=instance/('nano-stat-%d-receipt.json'%spec['pid'])
            enter_command(pin,['/usr/bin/python3','-I',str(BASE/'runtime/nano_stat_rebind.py'),'--owner',str(instance/'owner.json'),'--pid',str(spec['pid']),'--apply','--report',str(report)],capture_output=True)
            assert read(report)['status'] in ['STAT_CACHE_REBOUND','ALREADY_CURRENT_NO_WRITE']
        # Resource audit is read-only; keeps source termios and all private
        # descriptors untouched. A failure leaves only this instance frozen.
        op=dynamic_owner(pin);write(instance/'restore-resource-owner.private.json',op)
        enter_command(pin,['/usr/bin/python3','-I',str(BASE/'runtime/snapshot_worker.py'),'--owner',str(instance/'restore-resource-owner.private.json'),'--report',str(instance/'restore-resource-report.private.json'),'--pre-resume'],capture_output=True)
        audited=read(instance/'restore-resource-report.private.json');assert audited['status']=='PASS'
        source=read(read(instance/'config.private.json')['checkpoint']+'/manifest.private.json')
        differences,normalizations=compare_restored_resources(source['source_processes'],audited['applications'])
        write(instance/'restore-resource-comparison.json',{'status':'PASS' if not differences else 'FAIL','applications':len(audited['applications']),'differences':differences,'fd_flag_normalizations':normalizations})
        assert not differences,'Restored resource state differs from snapshot'
        await_restored_idle(pin,instance,group)
        freeze(group,0);write(instance/'activation-report.json',{'status':'HOST_ARCH_RESTORED_RUNNING','application_count':len(op['applications']),'nano_stat_rebinds':len(owner['file_snapshots']),'application_cgroup_frozen':False,'source_checkpoint_unchanged':True})
        activated=True
    finally:
        try:
            if group is not None and not activated:
                assert native_client.identity(group)==owner['app_cgroup_identity']
                freeze(group,1)
        finally:pin.close()

def save(name, checkpoint_name):
    owned_base()
    instance = BASE / 'instances' / name_(name)
    checkpoint = BASE / 'checkpoints' / name_(checkpoint_name)
    pin = native_client.PinnedRuntime(instance / 'owner.json')
    try:
        exclusive(pin)
        created = False
        lease = None
        try:
            with save_guard.guarded_save(pin) as lease:
                clients = enter_command(pin, ['/usr/bin/tmux', '-N', '-S', pin.owner['socket_logical'],
                                       'list-clients', '-F', '#{client_pid}'],
                                       save_lease=lease, capture_output=True, text=True, timeout=10)
                if clients.stdout.strip():
                    raise RuntimeError('Attached native tmux clients must detach before saving')
                lease.freeze()
                owner = dynamic_owner(pin)
                checkpoint.mkdir(mode=0o700)
                created = True
                op = checkpoint / 'operation-owner.private.json'
                write(op, owner)
                report = checkpoint / 'save-report.json'
                # The worker can finish without a parent reading its stdout.
                log_fd = os.open(checkpoint / 'worker.private.log',
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(log_fd, 'wb') as log:
                    enter_command(pin, ['/usr/bin/python3', '-I', str(BASE / 'runtime/snapshot_worker.py'),
                                        '--owner', str(op), '--checkpoint', str(checkpoint), '--report', str(report)],
                                  save_lease=lease, stdout=log, stderr=subprocess.STDOUT, timeout=600)
                result = read(report)
                if result['status'] != 'DUMPED_LEAVE_RUNNING':
                    raise RuntimeError('Native save worker did not complete')
        finally:
            if lease is not None and lease.released:
                cleanup = {'status': 'OWNED_APPLICATION_CGROUP_THAWED', 'checkpoint': str(checkpoint),
                           'group_identity_verified': True, 'frozen_after': 0, 'signal_stop_used': False}
                write(instance / 'last-save-freeze-cleanup.json', cleanup)
                if created:
                    write(checkpoint / 'freeze-cleanup.json', cleanup)
    finally:
        pin.close()
    verify_checkpoint(checkpoint)
    print(json.dumps(result))


def status(name):
    owned_base();instance=BASE/'instances'/name_(name);pin=native_client.PinnedRuntime(instance/'owner.json')
    try:
        owner=pin.owner;group=Path(owner['app_cgroup_host_path']);reason=None
        try:
            current=dynamic_owner(pin);count=len(current['applications'])
        except (AssertionError,OSError) as error:
            # A running ssh/editor outside the bounded snapshot profile does
            # not make the managed tmux server dead. Save remains strict.
            reason=str(error) or 'Current application tree differs from the bounded snapshot profile'
            pin._check_processes();pin.alive();count=len((group/'cgroup.procs').read_text().split())
        print(json.dumps({'status':'OWNED_NATIVE_RUNTIME_ALIVE','instance':str(instance),'applications':count,'server_host_pid':owner['server_host_pid'],'private_pid_namespace':owner['pid_namespace'],'frozen':'frozen 1' in (group/'cgroup.events').read_text(),'snapshot_supported':False if reason else None,'snapshot_preflight_complete':False,'snapshot_profile_reason':reason or 'Basic tree profile passed; full save preflight is still required'}))
    finally:pin.close()

def report_operator_error(error):
    message=str(error)
    if isinstance(error,subprocess.TimeoutExpired):
        message='A required helper timed out. Inspect the instance/checkpoint private reports under '+str(BASE)+'.'
    elif isinstance(error,subprocess.CalledProcessError):
        message='A required helper failed (exit %d). Inspect the instance/checkpoint private report and log files under %s.'%(error.returncode,BASE)
    elif isinstance(error,FileExistsError):
        message='Destination already exists. Choose a new instance or checkpoint name; existing state was not replaced.'
    elif isinstance(error,FileNotFoundError):
        message='Required file or process is absent: '+str(error.filename or message)+'. Choose a live instance, or restore a checkpoint into a new instance.'
    elif 'boot' in message.lower():
        message=message+'. This owner belongs to another boot. Restore a checkpoint into a NEW instance; do not edit owner.json.'
    elif not message:
        message='A required runtime/checkpoint consistency check failed. Inspect the selected instance and checkpoint metadata; no bypass was applied.'
    print('arch-m2m-control: '+message,file=sys.stderr)

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='action',required=True)
    for action in ['prepare','restore']:
        a=sub.add_parser(action);a.add_argument('--checkpoint',required=True);a.add_argument('--name',required=True)
    for action in ['start','status']:a=sub.add_parser(action);a.add_argument('name')
    a=sub.add_parser('verify');a.add_argument('--checkpoint',required=True)
    a=sub.add_parser('save');a.add_argument('name');a.add_argument('--checkpoint-name',required=True)
    a=p.parse_args();os.umask(0o077)
    if a.action in ['prepare','restore']:
        prepare(a.checkpoint,a.name)
        if a.action=='restore':start(a.name)
    elif a.action=='start':start(a.name)
    elif a.action=='status':status(a.name)
    elif a.action=='save':save(a.name,a.checkpoint_name)
    else:
        m=verify_checkpoint(a.checkpoint);print(json.dumps({'status':'CHECKPOINT_VERIFIED','application_count':m['application_count'],'images':len(m['image_manifest'])}))
if __name__=='__main__':
    try:main()
    except (native_client.GuardError,AssertionError,OSError,RuntimeError,subprocess.CalledProcessError,subprocess.TimeoutExpired) as error:
        report_operator_error(error);raise SystemExit(2)
