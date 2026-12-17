from pathlib import Path
import os, stat, ctypes

DATA = Path(r'C:\TMA')
CODE = Path(r'C:\ufd\env\scripts\TMA')
FOLDERS = ('database','reports','exports','logs','snapshots','config')
REPARSE = 0x400
CLOUD_BITS = 0x1000 | 0x40000 | 0x400000 # offline, recall on open/data access

def admin():
    return bool(ctypes.windll.shell32.IsUserAnAdmin()) if os.name == 'nt' else os.geteuid() == 0

def abs_path(p):
    return Path(os.path.abspath(p))

def inside(p, parent):
    try:
        return os.path.commonpath([os.path.normcase(str(abs_path(p))),os.path.normcase(str(abs_path(parent)))]) == os.path.normcase(str(abs_path(parent)))
    except ValueError:
        return False

def attrs(st):
    return getattr(st, 'st_file_attributes', 0)

def linked(st):
    return stat.S_ISLNK(st.st_mode) or bool(attrs(st) & REPARSE)

def safe_chain(p, allow_missing=False):
    p = abs_path(p)
    for q in reversed([p,*p.parents]):
        try: s = q.lstat()
        except FileNotFoundError:
            if allow_missing: continue
            raise
        if linked(s) or attrs(s) & CLOUD_BITS:
            raise ValueError(f'Percorso non sicuro (link/reparse/placeholder): {q}')
    return p

def protected(p, data=DATA, code=CODE):
    return inside(p,data) or inside(p,code)

def validate_root(p,data=DATA,code=CODE):
    p=safe_chain(p)
    if protected(p,data,code): raise ValueError('Radice protetta: '+str(p))
    if os.name == 'nt' and data == DATA and code == CODE and not inside(p, Path(r'C:\ufd')):
        raise ValueError('MVP: scansioni consentite soltanto sotto C:\\ufd')
    if not p.is_dir(): raise ValueError('La radice deve essere una directory esistente')
    return p

def cloud_kind(p,s):
    known = {'onedrive','dropbox','google drive','googledrive','my drive','il mio drive','icloud drive','sharepoint','drives condivisi','shared drives'}
    names = [x.casefold() for x in Path(p).parts]
    if attrs(s)&CLOUD_BITS: return 'placeholder_or_offline'
    if any(x in known or x.startswith(('onedrive -','dropbox (','google drive (')) for x in names): return 'cloud_path_hint'
    if linked(s): return 'reparse_or_link'
    return 'unknown_or_local'

def ensure_data(data=DATA):
    data=safe_chain(data,True)
    data.mkdir(parents=True,exist_ok=True)
    for name in FOLDERS:
        p=safe_chain(data/name,True); p.mkdir(exist_ok=True)
    return data

def safe_output(p):
    p=safe_chain(p,True)
    if p.exists():
        s=p.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1: raise ValueError(f'Output non sicuro: {p}')
    return p
