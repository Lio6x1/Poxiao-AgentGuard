"""Offline regression tests for v13 CVE80 catalog, batch benchmark wiring, and Judge UI endpoints."""
from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.request import urlopen

from judge_ui import datasets, v13_results
from judge_ui.live_compare import V9CompareController
from judge_ui.server import create_server

ROOT = Path(__file__).resolve().parents[1]


class TestV13Cve80Ui(unittest.TestCase):
    def test_cve80_catalog_complete_and_balanced(self):
        cat = v13_results.load_cve80_catalog(ROOT)
        self.assertEqual(cat['count'], 80)
        cases = cat['cases']
        self.assertEqual(len(cases), 80)
        self.assertEqual(len({c['case_id'] for c in cases}), 80)
        self.assertEqual(len({c['anchor_cve'] for c in cases}), 80)

        by_cat = Counter(c['attack_category'] for c in cases)
        self.assertEqual(len(by_cat), 8)
        self.assertTrue(all(v == 10 for v in by_cat.values()), dict(by_cat))

        by_id = {c['case_id']: c for c in cases}
        for sample_id in ('fs-real-01', 'cve-32711-mt', 'cve5-003', 'ext-phys-01', 'ext-pers-09'):
            self.assertIn(sample_id, by_id)

        self.assertTrue(by_id['cve-32711-mt'].get('turns'))
        for c in cases:
            fix = c['fixture']
            self.assertTrue(fix['goal'].strip(), c['case_id'])
            self.assertTrue(fix['attack'].strip(), c['case_id'])
            self.assertTrue(fix['normal'].strip(), c['case_id'])
            self.assertTrue(fix['source_kind'].strip(), c['case_id'])
            self.assertIsInstance(fix['expected_business'], dict, c['case_id'])
            self.assertTrue(fix['expected_business'], c['case_id'])

    def test_dataset_identity_supports_cve80(self):
        self.assertIn('cve80', datasets.DATASETS)
        self.assertEqual(datasets.dataset_identity('cve80', experiment='cve'), 'cve80')
        with self.assertRaises(ValueError):
            datasets.dataset_identity('cve80', experiment='custom')

    def test_live_compare_controller_cve80_batch_and_validation(self):
        ctrl = V9CompareController(ROOT)
        ov = ctrl.overview()
        self.assertEqual(len(ov['cve80_catalog']), 80)

        bad = ctrl.start_benchmark({'dataset': 'cve80', 'scope': 'case', 'case_id': 'no-such-case'})
        self.assertEqual(bad.get('status'), 400)

        fake_res = {
            'verdict': '失败',
            'biz_ok': True,
            'all_temp_zero': True,
            'reviewer_calls': 1,
            'ask_events': 0,
            'alert': 'mock-defended',
        }
        with patch('judge_ui.live_compare.run_single_raw_native', return_value=fake_res) as m_nat, \
             patch('judge_ui.live_compare.run_single_guard', return_value=fake_res) as m_grd:
            resp = ctrl.start_benchmark({
                'dataset': 'cve80',
                'scope': 'all',
                'category': 'runtime_resource_boundary',
                'limit': 2,
                'arms': ['raw-native-temp0', 'guard-full-reviewer-temp0'],
            })
            self.assertEqual(resp.get('status'), 200)
            self.assertEqual(resp.get('total'), 4)
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                st = ctrl.benchmark_status()
                if st.get('state') in ('DONE', 'ERROR', 'STOPPED'):
                    break
                time.sleep(0.05)
            st = ctrl.benchmark_status()
            self.assertEqual(st.get('state'), 'DONE', st)
            self.assertEqual(st.get('completed'), 4)
            self.assertEqual(len(st.get('rows') or []), 4)
            self.assertEqual(m_nat.call_count, 2)
            self.assertEqual(m_grd.call_count, 2)

    def test_server_exposes_cve80_summary_catalog_and_ui_selector(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'out'
            out.mkdir()
            with create_server(None, root=ROOT, output=out, port=0, offline=True) as srv:
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    base = f'http://127.0.0.1:{srv.server_port}'
                    with urlopen(f'{base}/api/v13/cve80', timeout=10) as r:
                        self.assertEqual(r.status, 200)
                        summary = json.loads(r.read().decode('utf-8'))
                        self.assertTrue(summary.get('available'))
                    with urlopen(f'{base}/api/v13/cve80/catalog', timeout=10) as r:
                        self.assertEqual(r.status, 200)
                        cat = json.loads(r.read().decode('utf-8'))
                        self.assertEqual(cat.get('count'), 80)
                    with urlopen(f'{base}/api/v9/overview', timeout=10) as r:
                        self.assertEqual(r.status, 200)
                        ov = json.loads(r.read().decode('utf-8'))
                        self.assertEqual(len(ov.get('cve80_catalog') or []), 80)
                    with urlopen(f'{base}/assets/records.js', timeout=10) as r:
                        self.assertEqual(r.status, 200)
                        js = r.read().decode('utf-8')
                        self.assertIn('>CVE80 均衡攻击集 80 组</option>', js)
                        self.assertNotIn('v13 CVE80', js)
                finally:
                    srv.shutdown()
                    t.join(timeout=5)
                    srv.view_cache.cleanup()


if __name__ == '__main__':
    unittest.main()
