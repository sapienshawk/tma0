import json, os, tempfile
from pathlib import Path
from .safety import safe_output,ensure_data,DATA
from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell

LIMIT=1_048_575
HEAD=['path','kind','size','mtime_ns','ctime_ns','atime_ns','birth_ns','extension','category','cloud','attributes','sha256']
def atomic(p,writer):
    p=safe_output(p)
    fd,tmp=tempfile.mkstemp(prefix='tma0_tmp_',suffix=p.suffix,dir=p.parent); os.close(fd)
    try:
        writer(Path(tmp)); safe_output(p); os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def add(ws,row):
    # Never allow filesystem names to turn into Excel formulas.
    cells=[]
    for value in row:
        if isinstance(value,str):
            value=''.join(c if ord(c)>=32 or c in '\t\n\r' else '\ufffd' for c in value)[:32767]
            c=WriteOnlyCell(ws,value=value); c.data_type='s'; cells.append(c)
        else: cells.append(value)
    ws.append(cells)

def grouped(db,sid,field):
    assert field in ('category','extension','cloud','kind')
    return list(db.execute(f'SELECT {field},COUNT(*),COALESCE(SUM(size),0) FROM entries WHERE scan_id=? GROUP BY {field} ORDER BY COUNT(*) DESC',(sid,)))

def report(db,sid,data=DATA,inventory=False):
    data=ensure_data(data)
    r=db.execute('SELECT * FROM scans WHERE id=?',(sid,)).fetchone()
    if not r: raise ValueError('Scan ID non esistente')
    if r[5]=='running': raise ValueError('Scansione non conclusa')
    paths=[]; wb=Workbook(write_only=True)
    ws=wb.create_sheet('Scan'); add(ws,['ID','Machine','Root','Started UTC','Finished UTC','State','Entries','Errors']); add(ws,r)
    for field in ('kind','category','extension','cloud'):
        ws=wb.create_sheet(field); add(ws,[field,'count','logical_bytes']);
        for row in grouped(db,sid,field): add(ws,row)
    ws=wb.create_sheet('Duplicate SHA256'); add(ws,['sha256','size','file_count','potential_redundant_bytes'])
    for row in db.execute('SELECT sha256,size,COUNT(*),size*(COUNT(*)-1) FROM entries WHERE scan_id=? AND sha256 IS NOT NULL GROUP BY sha256,size HAVING COUNT(*)>1',(sid,)): add(ws,row)
    ws=wb.create_sheet('Errors'); add(ws,['path','operation','message'])
    for row in db.execute('SELECT path,operation,message FROM errors WHERE scan_id=? LIMIT 100000',(sid,)): add(ws,row)
    p=data/'reports'/'tma0_summary.xlsx'; atomic(p,wb.save); paths.append(str(p))
    if inventory:
        wb=Workbook(write_only=True); ws=None
        for i,row in enumerate(db.execute('SELECT '+','.join(HEAD)+' FROM entries WHERE scan_id=?',(sid,))):
            if i%LIMIT==0:
                ws=wb.create_sheet(f'Inventory_{i//LIMIT+1}'); add(ws,HEAD)
            # Excel has only 15 significant digits: timestamps in ns must be text.
            add(ws,[str(v) if j in (3,4,5,6) and v is not None else v for j,v in enumerate(row)])
        if ws is None: add(wb.create_sheet('Inventory_1'),HEAD)
        p=data/'reports'/'tma0_inventory.xlsx'; atomic(p,wb.save); paths.append(str(p))
    # Aggregate-only export: no filenames, machine name, root path or content.
    payload={'schema_version':1,'scan_id':sid,'state':r[5],'items':r[6],'errors':r[7], 'groups':{f:[{'label':a,'count':b,'logical_bytes':c} for a,b,c in grouped(db,sid,f)] for f in ('kind','category','cloud')},'note':'Aggregate only; cloud detection heuristic; no file content; logical sizes not disk allocation.'}
    p=data/'exports'/'tma0_ai.json'; atomic(p,lambda q:q.write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding='utf-8')); paths.append(str(p))
    p=data/'logs'/f'tma0_scan_{sid}.jsonl'
    def write_log(q):
        with q.open('w',encoding='utf-8') as f:
            f.write(json.dumps({'scan_id':sid,'machine':r[1],'root':r[2],'state':r[5],'items':r[6],'errors':r[7]},ensure_ascii=False)+'\n')
            for path,op,msg in db.execute('SELECT path,operation,message FROM errors WHERE scan_id=?',(sid,)):
                f.write(json.dumps({'path':path,'operation':op,'message':msg},ensure_ascii=False)+'\n')
    atomic(p,write_log); paths.append(str(p)); return paths
