import datetime
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from test_rollout import m

ROOT = Path(__file__).resolve().parents[1]

class ExportTests(unittest.TestCase):
    def test_script_checksum(self):
        expected = (ROOT / 'SHA256SUMS').read_text().split()[0]
        self.assertEqual(hashlib.sha256((ROOT / 'oke_upgrade_check.py').read_bytes()).hexdigest(), expected)

    def test_sequential_rounds_and_downgrade(self):
        rounds = m.build_rounds('1.33.10', '1.37.1', [], {'1.34': '1.34.10', '1.35': '1.35.2', '1.36': '1.36.4'})
        self.assertEqual([r['To'] for r in rounds], ['1.34.10', '1.35.2', '1.36.4', '1.37.1'])
        with self.assertRaises(ValueError):
            m.build_rounds('1.37.1', '1.36.4', [], {})

    def test_catalog(self):
        m.validate_catalog(m.CATALOG)
        self.assertEqual(len(m.CATALOG['projects']), 24)
        for image, expected in [('docker.io/calico/node:v3.33.0','calico'), ('quay.io/cilium/cilium:v1.20.5','cilium'), ('velero/velero:v1.19.0','velero'), ('traefik:v3.8.0','traefik')]:
            self.assertEqual(m.identify(image,m.CATALOG)[0], expected)

    def test_synthetic_report_output(self):
        inventory = {
            'schema_version':3, 'context':'synthetic-test', 'collected_at':'2026-11-30T00:00:00+00:00',
            'provider':'kubernetes', 'cluster':{}, 'kubernetes':{'server':'v1.36.1','client':'v1.36.1'},
            'resources':{'workloads':[]}, 'coverage':[{'Query':'synthetic inventory','Status':'UNVERIFIED','Detail':'No live data'}],
            'nodepools':[], 'virtual_nodepools':[], 'addons':[], 'addon_catalogs':{}, 'offered_versions':[], 'images':{}
        }
        report = m.build_report(inventory,m.CATALOG,'1.37.1',today=datetime.date(2026,11,30))
        self.assertIn('Workload rollout',report['sheets'])
        for name in ('CRD details','Webhook details'):
            self.assertNotIn(name,report['sheets'])
        for name in ('Upgrade runbook','Upgrade notes','Critical checks'):
            self.assertIn(name,report['sheets'])
        self.assertNotEqual(report['stages'][0]['Gate'],'READY')
        with tempfile.TemporaryDirectory() as d:
            d=Path(d)
            m.write_xlsx(d/'test.xlsx',report['sheets'])
            m.write_html(d/'test.html',report)
            with zipfile.ZipFile(d/'test.xlsx') as z:
                self.assertIn('xl/workbook.xml',z.namelist())
            self.assertIn('<h2>Upgrade runbook</h2>',(d/'test.html').read_text())
            json.dumps(report)

if __name__ == '__main__':
    unittest.main()
