import os, stat, socket, hashlib
from datetime import datetime, timezone
from pathlib import Path
from .safety import DATA,CODE,attrs,linked,protected,validate_root,cloud_kind,safe_chain,CLOUD_BITS

def now(): return datetime.now(timezone.utc).isoformat()

def classify(p):
    parts={x.casefold() for x in p.parts}; ext=p.suffix.lower()
    if parts & {'.git','.venv','venv','node_modules','__pycache__','.pytest_cache','site-packages','dist','build','.cache'}: return 'technical_noise'
    for cat, exts in {'document':'.pdf .doc .docx .txt .md .odt .rtf','spreadsheet':'.xls .xlsx .csv .ods','presentation':'.ppt .pptx .odp','image':'.jpg .jpeg .png .gif .webp .svg .heic','video':'.mp4 .mov .avi .mkv .webm','audio':'.mp3 .wav .flac .m4a','code':'.py .js .ts .java .cpp .c .h .ps1 .ino .html .css .json .yaml .yml .sql','archive':'.zip .7z .rar .tar .gz','design':'.stl .step .dwg .dxf .skp','database':'.db .sqlite .sqlite3'}.items():
        if ext in exts.split(): return cat
    return 'other'

def walk(root,data=DATA,code=CODE):
    root=validate_root(root,data,code)
    pending=[root]
    while pending:
        p=pending.pop()
        if protected(p,data,code): continue
        try:
            safe_chain(p.parent)
            s=p.lstat()
        except (OSError,ValueError) as e:
            yield ('error',p,'stat',str(e)); continue
        is_link=linked(s); cloud=cloud_kind(p,s)
        kind='link_or_reparse' if is_link else 'directory' if stat.S_ISDIR(s.st_mode) else 'file' if stat.S_ISREG(s.st_mode) else 'special'
        yield ('entry',p,kind,s,cloud)
        if kind!='directory' or attrs(s)&CLOUD_BITS: continue
        try:
            with os.scandir(p) as it:
                for entry in it: pending.append(Path(entry.path))
        except OSError as e: yield ('error',p,'enumerate',str(e))

def scan(db,root,limit=None,dry_run=False,data=DATA,code=CODE):
    root=validate_root(root,data,code); count=errors=0; state='complete'; sid=None
    if not dry_run:
        sid=db.execute('INSERT INTO scans(machine,root,started,state) VALUES(?,?,?,?)',(socket.gethostname(),str(root),now(),'running')).lastrowid; db.commit()
    try:
        for item in walk(root,data,code):
            if item[0]=='error':
                errors+=1
                if not dry_run: db.execute('INSERT INTO errors VALUES(?,?,?,?)',(sid,str(item[1]),item[2],item[3]))
            else:
                _,p,kind,s,cloud=item; count+=1
                if not dry_run:
                    db.execute('INSERT INTO entries VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(sid,str(p),kind,s.st_size if kind=='file' else None,s.st_mtime_ns,s.st_ctime_ns,s.st_atime_ns,getattr(s,'st_birthtime_ns',None),p.suffix.lower() if kind=='file' else '',classify(p) if kind=='file' else kind,cloud,attrs(s),None))
                if count%10000==0:
                    print(f'{count:,} voci, {errors} errori',flush=True)
                    if not dry_run: db.commit()
                if limit is not None and count>=limit: state='limited'; break
    except BaseException:
        state='interrupted'; raise
    finally:
        if not dry_run:
            db.execute('UPDATE scans SET finished=?,state=?,items=?,errors=? WHERE id=?',(now(),state,count,errors,sid)); db.commit()
    return {'scan_id':sid,'state':state,'items':count,'errors':errors,'dry_run':dry_run}

def fingerprint(db,sid,root,data=DATA,code=CODE):
    # Explicit opt-in; known cloud paths and all reparse/offline files are excluded.
    root=validate_root(root,data,code)
    n=errors=skipped=0
    rows=db.execute('''SELECT path,size,mtime_ns FROM entries WHERE scan_id=? AND kind='file' AND size IN (SELECT size FROM entries WHERE scan_id=? AND kind='file' GROUP BY size HAVING COUNT(*)>1)''',(sid,sid))
    for raw,size,mtime in rows:
        p=Path(raw)
        try:
            if not p.is_relative_to(root) or protected(p,data,code): skipped+=1; continue
            safe_chain(p)
            s=p.lstat()
            if not stat.S_ISREG(s.st_mode) or s.st_size!=size or s.st_mtime_ns!=mtime or cloud_kind(p,s)!='unknown_or_local': skipped+=1; continue
            # Windows hashing is deliberately not enabled in this prototype: a normal open can hydrate a provider placeholder.
            if os.name=='nt': skipped+=1; continue
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as f:
                before=os.fstat(f.fileno())
                if not stat.S_ISREG(before.st_mode) or (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=(s.st_dev,s.st_ino,size,mtime): skipped+=1; continue
                h=hashlib.file_digest(f,'sha256').hexdigest(); after=os.fstat(f.fileno())
                if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns): skipped+=1; continue
            db.execute('UPDATE entries SET sha256=? WHERE scan_id=? AND path=?',(h,sid,raw)); n+=1
        except (OSError,ValueError) as e:
            errors+=1; db.execute('INSERT INTO errors VALUES(?,?,?,?)',(sid,raw,'hash',str(e)))
    db.commit(); return {'hashed':n,'skipped':skipped,'errors':errors}
