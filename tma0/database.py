import sqlite3
from .safety import ensure_data,safe_output,DATA
SCHEMA='''
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, machine TEXT NOT NULL, root TEXT NOT NULL, started TEXT NOT NULL, finished TEXT, state TEXT NOT NULL, items INTEGER DEFAULT 0, errors INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS entries(scan_id INTEGER NOT NULL, path TEXT NOT NULL, kind TEXT NOT NULL, size INTEGER, mtime_ns INTEGER, ctime_ns INTEGER, atime_ns INTEGER, birth_ns INTEGER, extension TEXT, category TEXT, cloud TEXT, attributes INTEGER, sha256 TEXT, PRIMARY KEY(scan_id,path));
CREATE INDEX IF NOT EXISTS entries_size ON entries(scan_id,kind,size);
CREATE TABLE IF NOT EXISTS errors(scan_id INTEGER,path TEXT,operation TEXT,message TEXT);
'''
def connect(data=DATA):
    data=ensure_data(data)
    p=safe_output(data/'database'/'tma0.db')
    for suffix in ('-journal','-wal','-shm'): safe_output(str(p)+suffix)
    db=sqlite3.connect(p, timeout=30)
    db.executescript(SCHEMA)
    return db

def latest(db):
    r=db.execute('SELECT id FROM scans ORDER BY id DESC LIMIT 1').fetchone()
    if not r: raise ValueError('Nessuna scansione disponibile')
    return r[0]
