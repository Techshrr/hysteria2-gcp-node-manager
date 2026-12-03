from pathlib import Path
import tempfile
import hashlib
import json
import unittest
from unittest.mock import Mock

from gcp_node.accounting import GIB
from gcp_node.discovery import discover, _fetch
from gcp_node.reconcile import summarize_csv, reconcile_account, _month_window, ACCOUNT_FIELDS, ACCOUNT_ALLOWANCE

META = {
    'project/project-id': 'test-project',
    'instance/id': '12345678',
    'instance/name': 'node-one',
    'instance/zone': 'projects/123/zones/us-west1-b',
    'instance/machine-type': 'projects/123/machineTypes/e2-micro',
}
STANDARD = 'AAAA-BBBB-CCCC'
GOOGLE = '92CB-C25F-B1D1'
HEADER = 'sku_id,pricing_unit,usage_amount\n'


class DiscoveryTests(unittest.TestCase):
    def test_non_gcp_does_not_query(self):
        fetch = Mock(side_effect=AssertionError('network must not be used'))
        with tempfile.TemporaryDirectory() as d:
            product = Path(d)/'product'
            self.assertIsNone(discover(product_file=product, fetch=fetch))
            product.write_text('Other VM')
            self.assertIsNone(discover(product_file=product, fetch=fetch))
        fetch.assert_not_called()

    def test_identity_only(self):
        with tempfile.TemporaryDirectory() as d:
            product = Path(d)/'product'
            product.write_text('Google Compute Engine\n')
            result = discover(product_file=product, fetch=META.__getitem__)
            self.assertEqual((result.project_id, result.zone, result.region, result.machine_type),
                             ('test-project', 'us-west1-b', 'us-west1', 'e2-micro'))
            self.assertEqual(result.instance_name, 'node-one')
            self.assertIsNone(result.network_tier)
            broken = dict(META, **{'instance/machine-type': 'projects/456/machineTypes/e2-micro'})
            with self.assertRaises(ValueError):
                discover(product_file=product, fetch=broken.__getitem__)

    def test_fixed_metadata_request(self):
        factory = Mock()
        connection = factory.return_value
        response = connection.getresponse.return_value
        response.status = 200
        response.getheader.return_value = 'Google'
        response.read.return_value = b'12345678\n'
        self.assertEqual(_fetch('instance/id', factory), '12345678')
        factory.assert_called_once_with('169.254.169.254', 80, timeout=2)
        connection.request.assert_called_once_with('GET', '/computeMetadata/v1/instance/id',
                                                  headers={'Metadata-Flavor': 'Google', 'Connection': 'close'})
        connection.close.assert_called_once()
        with self.assertRaises(ValueError):
            _fetch('instance/service-accounts/default/token', factory)
        self.assertEqual(factory.call_count, 1)

    def test_redirect_header_and_body_rejected(self):
        for status, flavor, data in ((302, 'Google', b'x'), (200, None, b'x'), (200, 'Google', b'x'*1025)):
            factory = Mock()
            response = factory.return_value.getresponse.return_value
            response.status = status
            response.getheader.return_value = flavor
            response.read.return_value = data
            with self.assertRaises(ValueError):
                _fetch('instance/id', factory)
            factory.return_value.close.assert_called_once()


class ReconciliationTests(unittest.TestCase):
    def parse(self, rows):
        return summarize_csv((HEADER+rows).encode(), standard_skus={STANDARD}, google_service_skus={GOOGLE})

    def test_reported_usage_and_precision(self):
        report = self.parse(f'{STANDARD},GiBy,1.5\n{GOOGLE},GiB,8.25\n')
        self.assertEqual(report.standard_bytes, 3*GIB//2)
        self.assertEqual(report.google_service_bytes, 33*GIB//4)
        self.assertIsNone(report.reported_remaining(200*GIB))
        self.assertEqual(report.reported_remaining(200*GIB, scope_confirmed=True), 200*GIB-3*GIB//2)
        report = self.parse(f'{STANDARD},By,0.1\n{GOOGLE},By,0.9\n')
        self.assertEqual((report.standard_bytes, report.google_service_bytes), (1, 0))

    def test_unknown_and_negative_never_increase_allowance(self):
        report = self.parse(f'{STANDARD},GiB,10\n{STANDARD},By,-10\nFFFF-FFFF-FFFF,GiB,1\n')
        self.assertEqual(report.standard_bytes, 10*GIB)
        self.assertTrue(report.negative_adjustment)
        self.assertEqual(report.unknown_skus, ('FFFF-FFFF-FFFF',))
        self.assertIsNone(report.reported_remaining(200*GIB, scope_confirmed=True))
        self.assertIsNone(self.parse('').reported_remaining(200*GIB, scope_confirmed=True))
        self.assertIsNone(self.parse(f'{GOOGLE},GiB,1\n').reported_remaining(200*GIB, scope_confirmed=True))

    def test_cost_only_report_not_accepted(self):
        with self.assertRaises(ValueError):
            summarize_csv(b'SKU,SKU ID,Service,Cost\nDrive,92CB-C25F-B1D1,Compute Engine,$0.00',
                          standard_skus={STANDARD}, google_service_skus={GOOGLE})

    def test_invalid_unit_duplicate_and_values(self):
        for rows in (f'{STANDARD},GB,1\n', f'{STANDARD},GiB,NaN\n', f'{STANDARD},GiB,1e2\n',
                     f'{STANDARD},GiB,1\n{STANDARD},GiB,2\n', 'not-a-sku,GiB,1\n'):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.parse(rows)
        with self.assertRaises(ValueError):
            summarize_csv(HEADER.encode(), standard_skus={STANDARD}, google_service_skus={STANDARD})


class AccountReconciliationTests(unittest.TestCase):
    ACCOUNT = 'AAAAAA-BBBBBB-CCCCCC'
    MONTH = '2026-11'

    def report(self, rows, *, meta_changes=None, policy_changes=None, now=None):
        start, end = _month_window(self.MONTH)
        current = start + 3 * 86400 if now is None else now
        policy = {'schema': 1, 'account': self.ACCOUNT, 'month': self.MONTH,
                  'standard_skus': [STANDARD], 'google_service_skus': [GOOGLE]}
        policy.update(policy_changes or {})
        policy_bytes = json.dumps(policy).encode()
        payload = (','.join(ACCOUNT_FIELDS) + '\n' + rows).encode()
        meta = {'schema': 1, 'account': self.ACCOUNT, 'month': self.MONTH,
                'scope': 'all_projects_all_regions', 'complete': True,
                'coverage_start': start, 'coverage_end': start + 3 * 86400 - 60,
                'generated_at': start + 3 * 86400 - 30,
                'export_watermark': start + 3 * 86400 - 120,
                'csv_sha256': hashlib.sha256(payload).hexdigest(),
                'policy_sha256': hashlib.sha256(policy_bytes).hexdigest()}
        meta.update(meta_changes or {})
        self.inputs = (payload, json.dumps(meta).encode(), policy_bytes)
        return reconcile_account(*self.inputs, expected_account=self.ACCOUNT,
                                 expected_month=self.MONTH, now=current)

    def row(self, project, sku=STANDARD, positive='1', negative='0', unit='GiB', account=None):
        return ','.join((account or self.ACCOUNT, project, sku, unit, positive, negative)) + '\n'

    def test_account_aggregation_includes_other_projects_and_account_level_usage(self):
        result = self.report(self.row('project-one', positive='100') +
                             self.row('project-two', positive='95') +
                             self.row('', positive='2') +
                             self.row('project-one', GOOGLE, positive='30'))
        self.assertEqual(result['reported_standard_bytes'], 197 * GIB)
        self.assertEqual(result['reported_google_service_bytes'], 30 * GIB)
        self.assertEqual(result['reported_remaining_bytes'], 3 * GIB)
        self.assertIsNone(result['authoritative_billing_remaining_bytes'])
        self.assertFalse(result['local_quota_changed'])
        self.assertFalse(result['eligible_for_automatic_quota_release'])
        self.assertEqual(len(result['projects']), 3)

    def test_exact_aggregate_rounding_and_over_limit(self):
        result = self.report(self.row('project-one', positive='0.1', unit='By') +
                             self.row('project-two', positive='0.1', unit='By'))
        self.assertEqual(result['reported_standard_bytes'], 1)
        self.assertEqual(result['reported_remaining_bytes'], ACCOUNT_ALLOWANCE - 1)
        result = self.report(self.row('project-one', positive='201'))
        self.assertEqual(result['reported_remaining_bytes'], 0)

    def test_unknown_sku_and_negative_corrections_block_estimate(self):
        result = self.report(self.row('project-one', positive='100', negative='-50') +
                             self.row('project-two', 'FFFF-FFFF-FFFF'))
        self.assertEqual(result['reported_standard_bytes'], 100 * GIB)
        self.assertIsNone(result['reported_remaining_bytes'])
        self.assertIn('negative_usage_adjustments', result['estimate_blockers'])
        self.assertIn('unreviewed_skus', result['estimate_blockers'])

    def test_partial_scope_and_stale_or_historical_report_block_estimate(self):
        start, end = _month_window(self.MONTH)
        for changes, now, expected in (
            ({'scope': 'partial'}, None, 'incomplete_or_unconfirmed_account_scope'),
            ({'complete': False}, None, 'incomplete_or_unconfirmed_account_scope'),
            ({'coverage_start': start + 1}, None, 'incomplete_or_unconfirmed_account_scope'),
            ({}, start + 5 * 86400, 'stale_usage_or_export_watermark'),
            ({}, end + 1, 'not_current_usage_month'),
        ):
            with self.subTest(changes=changes, now=now):
                result = self.report(self.row('project-one'), meta_changes=changes, now=now)
                self.assertIsNone(result['reported_remaining_bytes'])
                self.assertIn(expected, result['estimate_blockers'])

    def test_wrong_account_duplicate_rows_digest_and_invalid_adjustments_rejected(self):
        row = self.row('project-one')
        for rows in (row + row, self.row('project-one', account='XXXXXX-YYYYYY-ZZZZZZ'),
                     self.row('project-one', positive='-1'), self.row('project-one', negative='1'),
                     self.row('project-one', unit='GB')):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.report(rows)
        for change in ({'csv_sha256': '0' * 64}, {'policy_sha256': '0' * 64},
                       {'account': 'XXXXXX-YYYYYY-ZZZZZZ'}, {'schema': True}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.report(row, meta_changes=change)
        for change in ({'standard_skus': [STANDARD, STANDARD]}, {'google_service_skus': [STANDARD]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.report(row, policy_changes=change)

    def test_missing_standard_evidence_and_empty_report_do_not_assume_zero(self):
        for rows in ('', self.row('project-one', GOOGLE)):
            result = self.report(rows)
            self.assertIsNone(result['reported_remaining_bytes'])
            self.assertIn('no_standard_usage_evidence', result['estimate_blockers'])

    def test_published_summary_revalidates_freshness_and_hides_identifiers(self):
        from gcp_node.reconcile import publish_account_snapshot, read_account_summary, REPORT_FILE
        start, _ = _month_window(self.MONTH)
        current = start + 3 * 86400
        self.report(self.row('project-one', positive='123'))
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.assertEqual(read_account_summary(root), {'status': 'not_imported'})
            publish_account_snapshot(root, *self.inputs, expected_account=self.ACCOUNT,
                                     expected_month=self.MONTH, now=current)
            summary = read_account_summary(root, now=current)
            self.assertEqual(summary['reported_remaining_bytes'], 77 * GIB)
            self.assertNotIn(self.ACCOUNT, json.dumps(summary))
            self.assertNotIn('project-one', json.dumps(summary))
            self.assertIsNone(read_account_summary(root, now=current + 2 * 86400)['reported_remaining_bytes'])
            target = root / REPORT_FILE
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            target.chmod(0o644)
            self.assertEqual(read_account_summary(root), {'status': 'invalid'})
            target.unlink()
            target.symlink_to(root / 'missing')
            self.assertEqual(read_account_summary(root), {'status': 'invalid'})
            with self.assertRaises(OSError):
                publish_account_snapshot(root, *self.inputs, expected_account=self.ACCOUNT,
                                         expected_month=self.MONTH, now=current)

    def test_month_window_handles_dst_and_december_rollover(self):
        start, end = _month_window('2026-11')
        self.assertEqual(end - start, 30 * 86400 + 3600)
        start, end = _month_window('2026-12')
        self.assertEqual(end - start, 31 * 86400)


if __name__ == '__main__':
    unittest.main()
