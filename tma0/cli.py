import argparse, sys, os, json, sqlite3, socket
from pathlib import Path
from contextlib import closing
from . import __version__
from .safety import DATA,CODE,FOLDERS,admin,safe_chain,validate_root,inside,ensure_data
from .database import connect,latest
from .scanner import scan,fingerprint

def doctor():
    print(f'TMA-0 {__version__} | Transformative Memory Archaeology\nFrom Data to Evolution\n')
    print('Machine:',socket.gethostname()); print('Python:',sys.version.split()[0]); print('SQLite:',sqlite3.sqlite_version)
    print('Virtual environment:',sys.prefix!=sys.base_prefix); print('Administrator:',admin())
    ok=True
    for p in (CODE,DATA,*(DATA/n for n in FOLDERS)):
        try:
            safe_chain(p)
            if not p.is_dir(): raise ValueError('Not a directory')
            print('[OK]',p)
        except (OSError,ValueError,AssertionError) as e: print('[FAIL]',p,e); ok=False
    if inside(DATA,CODE) or inside(CODE,DATA): print('[FAIL] Overlapping paths'); ok=False
    print('Scan policy: metadata only; excludes code and data; skips reparse directories; no elevated scans')
    print('Windows SHA-256: disabled pending cloud-safety validation')
    print('Doctor:', 'PASS (path checks)' if ok else 'FAIL')
    if admin(): print('WARNING: elevated shell; open Win+R > pwsh for scan.')
    return 0 if ok else 1

def main(argv=None):
    p=argparse.ArgumentParser(prog='tma0',description='Transformative Memory Archaeology | From Data to Evolution')
    p.add_argument('--version',action='version',version=__version__)
    sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('doctor'); sub.add_parser('safety'); sub.add_parser('init'); sub.add_parser('status')
    s=sub.add_parser('scan'); s.add_argument('--root',required=True,type=Path); s.add_argument('--dry-run',action='store_true'); g=s.add_mutually_exclusive_group(required=True); g.add_argument('--limit',type=int); g.add_argument('--full',action='store_true')
    r=sub.add_parser('report'); r.add_argument('--scan-id',type=int); r.add_argument('--inventory',action='store_true')
    h=sub.add_parser('fingerprint'); h.add_argument('--scan-id',type=int)
    a=p.parse_args(argv)
    if os.name!='nt': print('This CLI targets Windows; library tests can run on POSIX.',file=sys.stderr); return 2
    try:
        if a.cmd in ('doctor','safety'): return doctor()
        if a.cmd in ('scan','fingerprint') and admin(): raise ValueError('Scansione bloccata: aprire una PowerShell non amministrativa.')
        if a.cmd=='scan':
            validate_root(a.root)
            if a.limit is not None and a.limit<=0: raise ValueError('--limit deve essere positivo')
            if a.dry_run:
                print(json.dumps(scan(None,a.root,a.limit,True),indent=2)); return 0
        if a.cmd=='fingerprint': raise ValueError('SHA-256 Windows non ancora abilitato: nessun contenuto verra aperto.')
        with closing(connect()) as db:
            if a.cmd=='init': print('Database ready:',DATA/'database'/'tma0.db')
            elif a.cmd=='scan': print(json.dumps(scan(db,a.root,a.limit),indent=2))
            elif a.cmd=='status':
                for row in db.execute('SELECT id,machine,root,state,items,errors,started,finished FROM scans ORDER BY id DESC LIMIT 20'): print(json.dumps(row,ensure_ascii=False))
            elif a.cmd=='report':
                from .reporter import report
                for path in report(db,a.scan_id if a.scan_id is not None else latest(db),inventory=a.inventory): print(path)
        return 0
    except (OSError,ValueError,sqlite3.Error) as e: print('TMA ERROR:',e,file=sys.stderr); return 1
    except KeyboardInterrupt: print('Interrotto.',file=sys.stderr); return 130

if __name__=='__main__': raise SystemExit(main())
