#!/usr/bin/python3
"""Read-only exact installed-Arch package provenance for explicitly named /usr files.

Input JSON on stdin: {"paths":[...]}. No network, package installation or repair.
Local pacman metadata is the trust source; package signatures are a separate
provenance layer and are never implied by this mtree comparison.
"""
import gzip,hashlib,json,os,re,subprocess,sys
from pathlib import Path

def digest(p):
    fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NOATIME)
    with os.fdopen(fd,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def command(args):
    return subprocess.run(args,capture_output=True,check=True,text=True,env={**os.environ,'LC_ALL':'C'}).stdout.strip()
def decode_mtree_name(s):return re.sub(r'\\([0-7]{3})',lambda m:chr(int(m.group(1),8)),s)
def main():
    cfg=json.load(sys.stdin);assert isinstance(cfg['paths'],list) and 0<len(cfg['paths'])<256
    rows=[];packages={};cache={}
    for logical in sorted(set(cfg['paths'])):
        assert isinstance(logical,str) and logical.startswith('/usr/') and '\0' not in logical and '..' not in Path(logical).parts
        path=Path(logical).resolve(strict=True);assert path.is_relative_to('/usr') and path.is_file()
        pkg=command(['/usr/bin/pacman','-Qqo','--',str(path)]);assert pkg and '\n' not in pkg
        name,version=command(['/usr/bin/pacman','-Q','--',pkg]).split(' ',1);assert name==pkg and '/' not in name+version
        database=Path('/var/lib/pacman/local')/(name+'-'+version);mtree=database/'mtree'
        if pkg not in cache:
            compressed=mtree.read_bytes();entries={};defaults={}
            for line in gzip.decompress(compressed).decode().splitlines():
                if not line or line.startswith('#'):continue
                fields=line.split();key=fields.pop(0)
                if key=='/set':defaults.update(dict(x.split('=',1) for x in fields));continue
                if key=='/unset':
                    for x in fields:defaults.pop(x,None)
                    continue
                entries[decode_mtree_name(key)]={**defaults,**dict(x.split('=',1) for x in fields if '=' in x)}
            cache[pkg]=entries;packages[pkg]={'version':version,'mtree_compressed_sha256':hashlib.sha256(compressed).hexdigest()}
        entry=cache[pkg]['./'+str(path).lstrip('/')];assert entry['type']=='file' and 'sha256digest' in entry
        actual=digest(path);st=path.stat();assert actual==entry['sha256digest'] and st.st_size==int(entry['size']),'Actual bytes differ from installed Arch package '+pkg
        rows.append({'logical_path':logical,'resolved_path':str(path),'package':pkg,'version':version,'bytes':st.st_size,'sha256':actual,'installed_mtree_match':True})
    first=Path('/proc/cpuinfo').read_text().split('\n\n')[0];cpu=dict(x.split(':',1) for x in first.splitlines() if ':' in x);cpu={k.strip():v.strip() for k,v in cpu.items()};flags=set(cpu.get('flags','').split())
    report={'schema':'arch-mapped-file-package-provenance-v1','status':'ALL_INSTALLED_MTREE_MATCH','files':rows,'packages':packages,'trust_scope':'read-only installed local pacman metadata; no fresh package signature-chain verification','cpu':{'model_name':cpu.get('model name'),'avx2':'avx2' in flags,'avx512f':'avx512f' in flags},'kernel':os.uname().release}
    print(json.dumps(report,indent=2))
if __name__=='__main__':main()
