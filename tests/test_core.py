import tempfile, unittest, os, json
from pathlib import Path
from contextlib import closing
from tma0.scanner import scan,fingerprint
from tma0.database import connect
from tma0.safety import validate_root
from tma0.reporter import report
from openpyxl import load_workbook

class Core(unittest.TestCase):
    def test_inventory_and_report(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); root=p/'source'; root.mkdir(); code=root/'code'; code.mkdir(); data=root/'out'; data.mkdir()
            (code/'secret.txt').write_text('ignored'); (data/'secret.txt').write_text('ignored')
            (root/'a.txt').write_text('same'); (root/'b.txt').write_text('same'); (root/'=1+1.txt').write_text('diff')
            if os.name!='nt': (root/'cycle').symlink_to(root,target_is_directory=True)
            with closing(connect(data)) as db:
                d=scan(None,root,2,True,data,code); self.assertEqual(d['state'],'limited'); self.assertEqual(db.execute('SELECT COUNT(*) FROM scans').fetchone()[0],0)
                r=scan(db,root,data=data,code=code); sid=r['scan_id']; self.assertEqual(r['state'],'complete')
                paths=[x[0] for x in db.execute('SELECT path FROM entries')]; self.assertFalse(any('secret.txt' in x for x in paths)); self.assertTrue(any('a.txt' in x for x in paths))
                self.assertEqual(db.execute('SELECT COUNT(sha256) FROM entries').fetchone()[0],0)
                if os.name!='nt':
                    result=fingerprint(db,sid,root,data,code); self.assertEqual(result['hashed'],3); self.assertEqual(db.execute('SELECT COUNT(*) FROM (SELECT sha256 FROM entries WHERE sha256 IS NOT NULL GROUP BY sha256 HAVING COUNT(*)=2)').fetchone()[0],1)
                files=report(db,sid,data,True); self.assertEqual(len(files),4)
                export=json.loads((data/'exports'/'tma0_ai.json').read_text()); self.assertNotIn(str(root),json.dumps(export)); self.assertEqual(export['state'],'complete')
                with self.assertRaises(ValueError): validate_root(code,data,code)
                wb=load_workbook(data/'reports'/'tma0_inventory.xlsx',read_only=True); self.assertTrue(all(c.data_type!='f' for row in wb.active for c in row)); wb.close()
    def test_protected_symlink_root(self):
        if os.name=='nt': self.skipTest('requires link privileges')
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); (p/'data').mkdir(); (p/'alias').symlink_to(p/'data',target_is_directory=True)
            with self.assertRaises(ValueError): validate_root(p/'alias',p/'data',p/'code')
    def test_limit_is_recorded(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); root=p/'src'; root.mkdir(); (root/'a').touch()
            with closing(connect(p/'data')) as db:
                r=scan(db,root,1,data=p/'data',code=p/'code'); self.assertEqual(r['state'],'limited')
                self.assertEqual(db.execute('SELECT state FROM scans').fetchone()[0],'limited')
if __name__=='__main__': unittest.main()
