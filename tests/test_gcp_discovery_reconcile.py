from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from gcp_node.accounting import GIB
from gcp_node.discovery import discover, _fetch
from gcp_node.reconcile import summarize_csv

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


if __name__ == '__main__':
    unittest.main()
