#!/usr/bin/python3
"""CRIU pre-resume hook: move exact restored tasks into the owned freezer.

The CRIU process, this hook, and PID1 remain outside apps. Request freezing but
never wait in the hook: CRIU may need to release ptrace stops before frozen=1.
"""
import hashlib,json,os,stat,sys
from pathlib import Path
BASE=Path('/srv/arch-m2m/native')
def sha(path):
 with Path(path).open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def write(path,value):
 tmp=path.with_name(path.name+'.new');fd=os.open(tmp,os.O_CREAT|os.O_TRUNC|os.O_WRONLY|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w')as f:json.dump(value,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
 tmp.replace(path)
def main():
 action=os.environ.get('CRTOOLS_SCRIPT_ACTION','')
 if action!='pre-resume':return 0
 os.umask(0o077);instance=Path(os.environ['ARCH_M2M_NATIVE_INSTANCE']).resolve(strict=True);assert instance.parent==BASE/'instances';assert(instance/'OWNER').read_text()=='arch-m2m-native-instance-v1\n'
 configpath=instance/'config.private.json';assert sha(configpath)==os.environ['ARCH_M2M_NATIVE_CONFIG_SHA256'];cfg=json.loads(configpath.read_bytes());rows=cfg.get('source_processes',cfg.get('processes'));expected={int(r['pid']):r for r in rows};assert len(expected)==len(rows) and 1 not in expected and os.getpid()not in expected and os.getppid()not in expected
 assert os.readlink('/proc/1/root')=='/'and os.readlink('/proc/self/root')=='/';anchor=cfg['host_root_identity'];st=os.stat('/');assert {'dev':st.st_dev,'ino':st.st_ino}==anchor
 record=json.loads((instance/'runtime-report.json').read_bytes());assert sha(__file__)==record['restore_hook_sha256'];assert os.readlink('/proc/self/ns/pid')==record['pid_namespace'];assert os.readlink('/proc/self/ns/mnt')==record['mount_namespace']
 group=Path(record['app_cgroup_host_path']).resolve(strict=True);assert group.name=='apps'and group.parent==Path(cfg['cgroup_host_path']);assert group.parent.name=='arch-m2m-native-'+instance.name+'.service';gs=group.stat();assert {'dev':gs.st_dev,'ino':gs.st_ino}==record['app_cgroup_identity'];cgline='0::/'+str(group.relative_to('/sys/fs/cgroup'))
 assert Path('/proc/self/cgroup').read_text().strip()!=cgline and Path('/proc/1/cgroup').read_text().strip()!=cgline
 existing={int(p)for p in(group/'cgroup.procs').read_text().split()};assert existing<=set(expected),'Unexpected tasks already in owned apps cgroup'
 identities=[];hashes={}
 for pid,row in sorted(expected.items()):
  task=Path('/proc')/str(pid);assert os.readlink(task/'ns/pid')==record['pid_namespace'];assert os.readlink(task/'ns/mnt')==record['mount_namespace'];assert os.readlink(task/'root')=='/'
  es=os.stat(task/'exe');key=(es.st_dev,es.st_ino,es.st_size,es.st_mtime_ns)
  if key not in hashes:hashes[key]=sha(task/'exe')
  assert hashes[key]==row['exe_sha256'],'Restored application ELF differs before resume'
  tail=(task/'stat').read_text().rsplit(')',1)[1].split();identities.append({'pid':pid,'start_ticks_host':tail[19]})
 for pid in sorted(expected):(group/'cgroup.procs').write_text(str(pid)+'\n')
 assert {int(p)for p in(group/'cgroup.procs').read_text().split()}==set(expected)
 (group/'cgroup.freeze').write_text('1\n');events=dict(line.split()for line in(group/'cgroup.events').read_text().splitlines())
 write(instance/'pre-resume-freeze.json',{'status':'OWNED_APPS_FREEZE_REQUESTED_BEFORE_RESUME','application_count':len(expected),'applications':identities,'apps_cgroup':str(group),'controller_outside_apps':True,'helper_pid':os.getpid(),'freeze_requested':True,'frozen_observed_at_hook':events.get('frozen')=='1','signal_stop_used':False})
 return 0
if __name__=='__main__':
 try:raise SystemExit(main())
 except BaseException as error:
  if not isinstance(error,SystemExit):
   try:
    instance=Path(os.environ['ARCH_M2M_NATIVE_INSTANCE']).resolve(strict=True)
    if instance.parent==BASE/'instances':write(instance/'pre-resume-freeze-failure.json',{'status':'FAILED','error_type':type(error).__name__,'error':str(error)})
   except Exception:pass
  raise
