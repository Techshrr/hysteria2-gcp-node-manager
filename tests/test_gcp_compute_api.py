import unittest
from unittest.mock import patch

from gcp_node.compute_api import read_network_tier
from gcp_node.discovery import ComputeIdentity

IDENTITY = ComputeIdentity('test-project', '123', '12345678', 'us-west1-b',
                           'us-west1', 'e2-micro', 'node-one')


class LocalNetworkTierTests(unittest.TestCase):
    def test_unknown_without_explicit_confirmation(self):
        result = read_network_tier(IDENTITY, clock=lambda: 123)
        self.assertEqual((result.status, result.tiers, result.checked_at), ('unknown', (), 0))

    def test_manual_confirmation_has_no_network_or_credentials(self):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            result = read_network_tier(IDENTITY, confirmed_standard=True, clock=lambda: 123)
        self.assertEqual((result.status, result.tiers, result.checked_at),
                         ('operator_confirmed', ('STANDARD',), 123))
        self.assertEqual((result.project_id, result.instance_id, result.zone, result.instance_name),
                         (IDENTITY.project_id, IDENTITY.instance_id, IDENTITY.zone, IDENTITY.instance_name))

    def test_invalid_confirmation_identity_and_clock_rejected(self):
        for value in ('true', 1, None, [], {}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                read_network_tier(IDENTITY, confirmed_standard=value)
        with self.assertRaises(ValueError):
            read_network_tier(None, confirmed_standard=True)
        with self.assertRaises(ValueError):
            read_network_tier(IDENTITY, confirmed_standard=True, clock=lambda: 0)


if __name__ == '__main__':
    unittest.main()
