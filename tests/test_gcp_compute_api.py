import json
import unittest
from unittest.mock import Mock

from gcp_node.compute_api import (
    _API_HOST, _METADATA_HOST, _METADATA_TOKEN_PATH, _SCOPE,
    _extract_tiers, _resource_path, _read_token, read_network_tier,
)
from gcp_node.discovery import ComputeIdentity

IDENTITY = ComputeIdentity('test-project', '123', '12345678', 'us-west1-b',
                           'us-west1', 'e2-micro', 'node-one')
TOKEN = 'ya29.' + 'x' * 40


def metadata_factory(*, status=200, flavor='Google', body=None):
    factory = Mock()
    conn = factory.return_value
    response = conn.getresponse.return_value
    response.status = status
    response.getheader.return_value = flavor
    response.read.return_value = body if body is not None else json.dumps({
        'access_token': TOKEN, 'expires_in': 3599, 'token_type': 'Bearer',
        'scope': _SCOPE,
    }).encode()
    return factory, conn


def api_factory(resource=None, *, status=200, body=None):
    factory = Mock()
    conn = factory.return_value
    response = conn.getresponse.return_value
    response.status = status
    response.read.return_value = body if body is not None else json.dumps(resource or {
        'id': '12345678', 'name': 'node-one',
        'zone': 'https://www.googleapis.com/compute/v1/projects/test-project/zones/us-west1-b',
        'networkInterfaces': [{'accessConfigs': [{'networkTier': 'STANDARD'}]}],
    }).encode()
    return factory, conn


class ComputeApiTests(unittest.TestCase):
    def test_scoped_metadata_token_request_is_fixed_and_closed(self):
        factory, conn = metadata_factory()
        self.assertEqual(_read_token(factory), TOKEN)
        factory.assert_called_once_with(_METADATA_HOST, 80, timeout=3)
        args, kwargs = conn.request.call_args
        self.assertEqual(args[0], 'GET')
        self.assertEqual(args[1].split('?', 1)[0], _METADATA_TOKEN_PATH)
        self.assertIn('compute.readonly', args[1])
        self.assertIn('enforce_scopes=true', args[1])
        self.assertEqual(kwargs['headers']['Metadata-Flavor'], 'Google')
        conn.close.assert_called_once()

    def test_metadata_rejects_redirect_header_oversize_and_bad_token(self):
        for kwargs in (
            {'status': 302}, {'flavor': None},
            {'body': b'x' * 16385},
            {'body': json.dumps({'access_token': TOKEN, 'expires_in': 0, 'token_type': 'Bearer'}).encode()},
            {'body': json.dumps({'access_token': TOKEN, 'expires_in': 3600, 'token_type': 'Basic'}).encode()},
            {'body': json.dumps({'access_token': TOKEN, 'expires_in': 3600, 'token_type': 'Bearer', 'scope': 'https://www.googleapis.com/auth/cloud-platform'}).encode()},
        ):
            factory, conn = metadata_factory(**kwargs)
            with self.subTest(kwargs=kwargs), self.assertRaises((RuntimeError, PermissionError)):
                _read_token(factory)
            conn.close.assert_called_once()

    def test_instance_path_uses_only_verified_identity(self):
        path = _resource_path(IDENTITY)
        self.assertTrue(path.startswith('/compute/v1/projects/test-project/zones/us-west1-b/instances/node-one?'))
        for invalid in ('../bad', 'a/b', ''):
            bad = ComputeIdentity(invalid, '123', '12345678', 'us-west1-b',
                                  'us-west1', 'e2-micro', 'node-one')
            with self.assertRaises(ValueError):
                _resource_path(bad)

    def test_network_tier_and_missing_tier(self):
        resource = {
            'id': '12345678', 'name': 'node-one',
            'zone': 'https://www.googleapis.com/compute/v1/projects/test-project/zones/us-west1-b',
            'networkInterfaces': [
                {'accessConfigs': [{'networkTier': 'STANDARD'}],
                 'ipv6AccessConfigs': []},
            ],
        }
        self.assertEqual(_extract_tiers(resource, IDENTITY), (('STANDARD',), 'verified'))
        resource['networkInterfaces'][0]['accessConfigs'][0].pop('networkTier')
        self.assertEqual(_extract_tiers(resource, IDENTITY), ((), 'unknown'))

    def test_incomplete_network_tier_never_verifies_standard(self):
        base = {
            'id': '12345678', 'name': 'node-one',
            'zone': 'https://www.googleapis.com/compute/v1/projects/test-project/zones/us-west1-b',
        }
        for missing in ({'ipv6AccessConfigs': [{}]}, {'accessConfigs': [{'networkTier': None}]},
                        {'accessConfigs': None}):
            with self.subTest(missing=missing):
                resource = dict(base, networkInterfaces=[
                    {'accessConfigs': [{'networkTier': 'STANDARD'}]}, missing])
                self.assertEqual(_extract_tiers(resource, IDENTITY), (('STANDARD',), 'unknown'))

    def test_mixed_interfaces_are_not_silently_collapsed(self):
        resource = {
            'id': '12345678', 'name': 'node-one',
            'zone': 'https://www.googleapis.com/compute/v1/projects/test-project/zones/us-west1-b',
            'networkInterfaces': [
                {'accessConfigs': [{'networkTier': 'STANDARD'}]},
                {'ipv6AccessConfigs': [{'networkTier': 'PREMIUM'}]},
            ],
        }
        self.assertEqual(_extract_tiers(resource, IDENTITY), (('PREMIUM', 'STANDARD'), 'mixed'))

    def test_identity_mismatch_and_unknown_tier_rejected(self):
        base = {
            'id': '12345678', 'name': 'node-one',
            'zone': 'https://www.googleapis.com/compute/v1/projects/test-project/zones/us-west1-b',
            'networkInterfaces': [{'accessConfigs': [{'networkTier': 'STANDARD'}]}],
        }
        for key, value in (('id', '99'), ('name', 'other'),
                           ('zone', 'https://www.googleapis.com/compute/v1/projects/other/zones/us-west1-b')):
            broken = dict(base, **{key: value})
            with self.assertRaises(ValueError):
                _extract_tiers(broken, IDENTITY)
        broken = dict(base, networkInterfaces=[{'accessConfigs': [{'networkTier': 'UNKNOWN'}]}])
        with self.assertRaises(ValueError):
            _extract_tiers(broken, IDENTITY)
        for bad_tier in ([], {}, 1):
            broken = dict(base, networkInterfaces=[{'accessConfigs': [{'networkTier': bad_tier}]}])
            with self.assertRaises(ValueError):
                _extract_tiers(broken, IDENTITY)
        broken = dict(base, zone='https://evil.example/compute/v1/projects/test-project/zones/us-west1-b')
        with self.assertRaises(ValueError):
            _extract_tiers(broken, IDENTITY)

    def test_api_uses_fixed_host_and_bearer_token_in_memory(self):
        meta, meta_conn = metadata_factory()
        api, api_conn = api_factory()
        result = read_network_tier(IDENTITY, metadata_connection_factory=meta,
                                   api_connection_factory=api, clock=lambda: 123)
        self.assertEqual((result.status, result.tiers, result.checked_at),
                         ('verified', ('STANDARD',), 123))
        api.assert_called_once()
        self.assertEqual(api.call_args.args[0:2], (_API_HOST, 443))
        request_args, request_kwargs = api_conn.request.call_args
        self.assertEqual(request_args[0], 'GET')
        self.assertIn('/instances/node-one?', request_args[1])
        self.assertEqual(request_kwargs['headers']['Authorization'], 'Bearer ' + TOKEN)
        meta_conn.close.assert_called_once()
        api_conn.close.assert_called_once()

    def test_permission_and_api_failure_are_fail_closed(self):
        meta, _ = metadata_factory()
        api, api_conn = api_factory(status=403, body=b'private details')
        with self.assertRaisesRegex(PermissionError, 'compute.instances.get'):
            read_network_tier(IDENTITY, metadata_connection_factory=meta,
                              api_connection_factory=api)
        api_conn.close.assert_called_once()
        meta, _ = metadata_factory()
        api, api_conn = api_factory(status=302)
        with self.assertRaisesRegex(RuntimeError, 'HTTP 302'):
            read_network_tier(IDENTITY, metadata_connection_factory=meta,
                              api_connection_factory=api)
        api_conn.close.assert_called_once()


if __name__ == '__main__':
    unittest.main()
