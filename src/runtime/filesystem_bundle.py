"""Small owned integration filesystem inventory/copy, not a legacy rootfs image."""
import hashlib,os,shutil,stat
from pathlib import Path

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def selected(root):
    paths=['fs']
    for relative in ['nano/configs','nano/file-expected.private.json','nano/prepare-report.private.json']:
        if (root/relative).exists():paths.append(relative)
    return paths

def inventory(root,paths):
    root=Path(root);result={}
    for relative in paths:
        top=root/relative;assert not top.is_symlink()
        files=[top,*top.rglob('*')] if top.is_dir() else [top]
        for path in files:
            st=path.lstat();key=str(path.relative_to(root));item={'mode':st.st_mode,'uid':st.st_uid,'gid':st.st_gid}
            if stat.S_ISDIR(st.st_mode):item['kind']='directory'
            elif stat.S_ISLNK(st.st_mode):item.update(kind='symlink',target=os.readlink(path),mtime_ns=st.st_mtime_ns)
            elif stat.S_ISREG(st.st_mode):item.update(kind='regular',bytes=st.st_size,sha256=sha(path),mtime_ns=st.st_mtime_ns)
            else:raise ValueError('Unsupported live IPC/device in compact filesystem bundle: '+key)
            result[key]=item
    return result

def copy(root,dest,paths):
    root=Path(root);dest=Path(dest);dest.mkdir(mode=0o700,exist_ok=True)
    for relative in paths:
        old=root/relative;new=dest/relative;assert not new.exists() and not new.is_symlink();new.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        if old.is_dir():shutil.copytree(old,new,symlinks=True)
        else:shutil.copy2(old,new,follow_symlinks=False)
        for path in [old,*old.rglob('*')] if old.is_dir() else [old]:
            target=dest/path.relative_to(root);s=path.lstat();os.chown(target,s.st_uid,s.st_gid,follow_symlinks=False)
            if not path.is_symlink():os.chmod(target,stat.S_IMODE(s.st_mode))
    expected=inventory(root,paths);assert inventory(dest,paths)==expected,'Compact filesystem copy differs'
    return expected
