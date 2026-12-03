"""Explicit read-only Compute Engine instance network-tier lookup.

This module is separate from identity discovery because it must obtain a short-
lived access token. It requests only the compute.readonly OAuth scope, keeps the
token in memory, calls one fixed instances.get endpoint, and never mutates GCP.
The service account must separately have the minimal compute.instances.get IAM
permission. Missing scope, permission, identity or network-tier fields fail
closed; no default tier or free-tier eligibility is inferred.
"""
from dataclasses import dataclass
import http.client
import json
import re
import ssl
import time
from urllib.parse import quote, urlencode, urlsplit

from .discovery import ComputeIdentity

_METADATA_HOST = '169.254.169.254'
_METADATA_TOKEN_PATH = '/computeMetadata/v1/instance/service-accounts/default/token'
_API_HOST = 'compute.googleapis.com'
_SCOPE = 'https://www.googleapis.com/auth/compute.readonly'
_MAX_TOKEN_BODY = 16384
_MAX_API_BODY = 1024 * 1024
_FIELDS = 'id,name,zone,networkInterfaces(accessConfigs(networkTier),ipv6AccessConfigs(networkTier))'
_ALLOWED_TIERS = frozenset({'PREMIUM', 'STANDARD'})


@dataclass(frozen=True)
class NetworkTierStatus:
    checked_at: int
    project_id: str
    zone: str
    instance_name: str
    instance_id: str
    tiers: tuple
    status: str


def _read_token(connection_factory=http.client.HTTPConnection):
    """Fetch one scoped token from the fixed metadata endpoint; never persist it."""
    connection = connection_factory(_METADATA_HOST, 80, timeout=3)
    path = _METADATA_TOKEN_PATH + '?' + urlencode({'enforce_scopes': 'true', 'scopes': _SCOPE})
    try:
        connection.request('GET', path, headers={
            'Metadata-Flavor': 'Google',
            'Connection': 'close',
            'Accept': 'application/json',
        })
        response = connection.getresponse()
        if response.status != 200 or response.getheader('Metadata-Flavor') != 'Google':
            raise RuntimeError('Compute Engine metadata token request was not accepted')
        body = response.read(_MAX_TOKEN_BODY + 1)
        if not 0 < len(body) <= _MAX_TOKEN_BODY:
            raise RuntimeError('metadata token response size is invalid')
        try:
            obj = json.loads(body.decode('utf-8'))
        except (UnicodeError, ValueError):
            raise RuntimeError('metadata token response is invalid') from None
        if type(obj) is not dict:
            raise RuntimeError('metadata token response is invalid')
        token = obj.get('access_token')
        expires = obj.get('expires_in')
        token_type = obj.get('token_type')
        if (not isinstance(token, str) or not 20 <= len(token) <= 8192
                or any(ord(ch) < 0x21 or ord(ch) > 0x7e for ch in token)
                or type(expires) is not int or expires <= 0
                or token_type != 'Bearer'):
            raise RuntimeError('metadata token response fields are invalid')
        # If the metadata server reports granted scopes, require the requested
        # read-only scope. The API call remains the final IAM authorization check.
        granted = obj.get('scope')
        if isinstance(granted, str) and _SCOPE not in granted.split():
            raise PermissionError('instance service account lacks compute.readonly scope')
        return token
    finally:
        connection.close()


def _resource_path(identity):
    if not isinstance(identity, ComputeIdentity):
        raise ValueError('a verified ComputeIdentity is required')
    fields = (identity.project_id, identity.zone, identity.instance_name)
    if (not re.fullmatch(r'[a-z][a-z0-9-]{4,28}[a-z0-9]', fields[0])
            or not re.fullmatch(r'[a-z][a-z0-9-]+-[a-z]', fields[1])
            or not re.fullmatch(r'[a-z]([-a-z0-9]{0,61}[a-z0-9])?', fields[2])
            or not re.fullmatch(r'[0-9]{1,20}', identity.instance_id)):
        raise ValueError('invalid verified instance identity')
    project, zone, name = (quote(value, safe='') for value in fields)
    return ('/compute/v1/projects/%s/zones/%s/instances/%s?%s'
            % (project, zone, name, urlencode({'fields': _FIELDS})))


def _extract_tiers(resource, identity):
    if type(resource) is not dict:
        raise ValueError('Compute Engine instance response is invalid')
    if str(resource.get('id', '')) != identity.instance_id or resource.get('name') != identity.instance_name:
        raise ValueError('Compute Engine instance identity mismatch')
    zone_value = resource.get('zone')
    zone = urlsplit(zone_value) if isinstance(zone_value, str) else None
    expected_zone_path = '/compute/v1/projects/%s/zones/%s' % (identity.project_id, identity.zone)
    if (zone is None or zone.scheme != 'https' or zone.netloc != 'www.googleapis.com'
            or zone.path != expected_zone_path or zone.query or zone.fragment):
        raise ValueError('Compute Engine zone identity mismatch')
    interfaces = resource.get('networkInterfaces')
    if type(interfaces) is not list:
        raise ValueError('Compute Engine network interface data is invalid')
    tiers = set()
    incomplete = False
    for interface in interfaces:
        if type(interface) is not dict:
            raise ValueError('Compute Engine network interface entry is invalid')
        for field in ('accessConfigs', 'ipv6AccessConfigs'):
            configs = interface.get(field, [])
            if configs is None:
                incomplete = True
                continue
            if type(configs) is not list:
                raise ValueError('Compute Engine access configuration is invalid')
            for config in configs:
                if type(config) is not dict:
                    raise ValueError('Compute Engine access configuration is invalid')
                tier = config.get('networkTier')
                if tier is None:
                    incomplete = True
                    continue
                if not isinstance(tier, str) or tier not in _ALLOWED_TIERS:
                    raise ValueError('Compute Engine returned an unknown network tier')
                tiers.add(tier)
    ordered = tuple(sorted(tiers))
    status = ('mixed' if len(ordered) > 1 else
              'unknown' if incomplete or not ordered else 'verified')
    return ordered, status


def read_network_tier(identity, *, metadata_connection_factory=http.client.HTTPConnection,
                      api_connection_factory=http.client.HTTPSConnection, clock=time.time):
    """Explicitly read this VM's configured external network tier; never change it.

    No environment proxy is consulted. Both endpoints are fixed; redirects are
    not followed. Tokens and response bodies are never included in exceptions.
    """
    token = _read_token(metadata_connection_factory)
    connection = api_connection_factory(_API_HOST, 443, timeout=5, context=ssl.create_default_context())
    try:
        connection.request('GET', _resource_path(identity), headers={
            'Authorization': 'Bearer ' + token,
            'Accept': 'application/json',
            'User-Agent': 'hy2-gcp-node-manager/0.1',
            'Connection': 'close',
        })
        response = connection.getresponse()
        if response.status != 200:
            # Do not expose response text: it can contain project or policy details.
            if response.status in (401, 403):
                raise PermissionError('Compute Engine instances.get was denied; check compute.readonly scope and compute.instances.get IAM permission')
            raise RuntimeError('Compute Engine instances.get returned HTTP %d' % response.status)
        body = response.read(_MAX_API_BODY + 1)
        if not 0 < len(body) <= _MAX_API_BODY:
            raise RuntimeError('Compute Engine instance response size is invalid')
        try:
            resource = json.loads(body.decode('utf-8'))
        except (UnicodeError, ValueError):
            raise RuntimeError('Compute Engine instance response is invalid') from None
        tiers, status = _extract_tiers(resource, identity)
        return NetworkTierStatus(int(clock()), identity.project_id, identity.zone,
                                  identity.instance_name, identity.instance_id, tiers, status)
    finally:
        connection.close()
