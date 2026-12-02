"""Opt-in, read-only Compute Engine identity discovery.

Never request service account tokens, custom metadata or arbitrary paths.
Metadata identity alone cannot establish network tier or free-tier eligibility.
"""
from dataclasses import dataclass
import http.client
from pathlib import Path
import re

_HOST = '169.254.169.254'
_PREFIX = '/computeMetadata/v1/'
_KEYS = ('project/project-id', 'instance/id', 'instance/name', 'instance/zone', 'instance/machine-type')
_LIMIT = 1024


@dataclass(frozen=True)
class ComputeIdentity:
    project_id: str
    project_number: str
    instance_id: str
    zone: str
    region: str
    machine_type: str
    instance_name: str
    # The metadata fields queried here do not prove the network tier.
    network_tier: None = None


def _fetch(key, connection_factory=http.client.HTTPConnection):
    if key not in _KEYS:
        raise ValueError('metadata path is not allowed')
    connection = connection_factory(_HOST, 80, timeout=2)
    try:
        connection.request('GET', _PREFIX + key, headers={'Metadata-Flavor': 'Google', 'Connection': 'close'})
        response = connection.getresponse()
        if response.status != 200 or response.getheader('Metadata-Flavor') != 'Google':
            raise ValueError('metadata response not accepted')
        value = response.read(_LIMIT + 1)
        if not 0 < len(value) <= _LIMIT:
            raise ValueError('metadata response size invalid')
        return value.decode('ascii').strip()
    finally:
        connection.close()


def discover(*, product_file=Path('/sys/class/dmi/id/product_name'), fetch=_fetch):
    """Return identity or None on non-GCP hosts; errors never imply eligibility."""
    try:
        product = product_file.read_text(encoding='ascii').strip()
    except (OSError, UnicodeError):
        return None
    if product != 'Google Compute Engine':
        return None
    project, instance, name, zone_path, machine_path = (fetch(key) for key in _KEYS)
    z = re.fullmatch(r'projects/([0-9]+)/zones/([a-z][a-z0-9-]+-[a-z])', zone_path)
    m = re.fullmatch(r'projects/([0-9]+)/machineTypes/([a-z][a-z0-9-]+)', machine_path)
    if not z or not m or z[1] != m[1]:
        raise ValueError('metadata resource identity mismatch')
    if (not re.fullmatch(r'[a-z][a-z0-9-]{4,28}[a-z0-9]', project)
            or not re.fullmatch(r'[0-9]{1,20}', instance)
            or not re.fullmatch(r'[a-z]([-a-z0-9]{0,61}[a-z0-9])?', name)):
        raise ValueError('invalid metadata identity')
    return ComputeIdentity(project, z[1], instance, z[2], z[2].rsplit('-', 1)[0], m[2], name)
