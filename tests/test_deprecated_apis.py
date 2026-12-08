import datetime
import unittest

from test_rollout import m


class DeprecatedApiTests(unittest.TestCase):
    def report(self, observations):
        resources = {} if observations is None else {'deprecated_apis': observations}
        inventory = {
            'schema_version': 3, 'context': 'synthetic-test',
            'collected_at': '2026-12-08T00:00:00+00:00',
            'provider': 'kubernetes', 'cluster': {},
            'kubernetes': {'server': 'v1.36.1', 'client': 'v1.36.1'},
            'resources': resources, 'coverage': [], 'nodepools': [],
            'virtual_nodepools': [], 'addons': [], 'addon_catalogs': {},
            'offered_versions': [], 'images': {},
        }
        return m.build_report(inventory, m.CATALOG, '1.37.1',
                              today=datetime.date(2026, 12, 8))

    def api_rows(self, report):
        return [r for r in report['sheets']['5 Readiness']
                if r['Component'] == 'API usage']

    def test_empty_and_unavailable_metrics_never_pass(self):
        for observations in (None, []):
            with self.subTest(observations=observations):
                report = self.report(observations)
                rows = self.api_rows(report)
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['Result'], 'UNVERIFIED')
                self.assertIn('Optional kubent/Pluto', rows[0]['Remarks / workaround'])
                self.assertNotEqual(report['stages'][0]['Gate'], 'READY')

    def test_future_or_unknown_removal_does_not_prove_coverage(self):
        for release in ('1.38', ''):
            with self.subTest(release=release):
                rows = self.api_rows(self.report([
                    {'Group': 'example.io', 'Version': 'v1beta1',
                     'Resource': 'widgets', 'RemovedIn': release}]))
                self.assertEqual(rows[0]['Result'], 'UNVERIFIED')
                self.assertIn('resets on process restart', rows[0]['Remarks / workaround'])
                if not release:
                    self.assertIn('removal release unknown', rows[0]['Remarks / workaround'])

    def test_observed_removal_remains_failure(self):
        for release in ('1.36', '1.37', '1.37.0'):
            with self.subTest(release=release):
                rows = self.api_rows(self.report([
                    {'Group': 'example.io', 'Version': 'v1beta1',
                     'Resource': 'widgets', 'RemovedIn': release}]))
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['Result'], 'FAIL')
                self.assertIn(release, rows[0]['Check'])
                self.assertTrue(rows[0]['Rounds'].startswith('R1'))


if __name__ == '__main__':
    unittest.main()
