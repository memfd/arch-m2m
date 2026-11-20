"""Exact native code/data backing-file profile for the current application tree."""
import base64,hashlib,os,stat
from pathlib import Path

def digest(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def capture(pids):
    files={};by_pid={};anonymous_exec=[]
    for pid in pids:
        names=set()
        for line in Path('/proc/%d/maps'%pid).read_text().splitlines():
            words=line.split(maxsplit=5);permissions=words[1]
            if len(words)<6:
                if 'x' in permissions:anonymous_exec.append({'pid':pid,'range':words[0]})
                continue
            path=words[5]
            if path.startswith('['):
                assert 'x' not in permissions or path in ['[vdso]','[vsyscall]'];continue
            assert path.startswith('/') and not path.endswith(' (deleted)'), 'Unexpected non-file/deleted mapping'
            assert path.startswith('/usr/') or path=='/etc/ld.so.cache','Unexpected application mapped file: '+path
            names.add(path)
            if path in files:continue
            s=os.stat(path);assert stat.S_ISREG(s.st_mode)
            with open(path,'rb') as f:is_elf=f.read(4)==b'\x7fELF'
            assert not is_elf or path.startswith('/usr/'),'Application code must be from host Arch /usr'
            files[path]={'path':path,'type':stat.S_IFMT(s.st_mode),'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid,'bytes':s.st_size,'sha256':digest(path),'elf':is_elf}
        by_pid[str(pid)]=sorted(names)
    assert not anonymous_exec,'Anonymous executable mappings remain'
    return {'schema':'arch-m2m-native-application-file-profile-v1','files':files,'by_pid':by_pid,'anonymous_executable_mappings':anonymous_exec,'all_code_under_usr':True}
