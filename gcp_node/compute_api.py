"""Local network-tier declaration (historical module name retained).

No cloud API, OAuth, service-account credential, token, socket or external
network request is used. The operator records the external network tier;
this is not a Google-verified assertion or a billing guarantee.
"""
from dataclasses import dataclass
import time

from .discovery import ComputeIdentity


@dataclass(frozen=True)
class NetworkTierStatus:
    checked_at: int
    project_id: str
    zone: str
    instance_name: str
    instance_id: str
    tiers: tuple
    status: str


def read_network_tier(identity, *, confirmed_standard=False, clock=time.time):
    """Return unknown unless the operator explicitly confirms Standard Tier.

    This function intentionally cannot request Google credentials. Keep the
    module and result type compatible with the signed bundle file set.
    """
    if not isinstance(identity, ComputeIdentity):
        raise ValueError('a discovered ComputeIdentity is required')
    if type(confirmed_standard) is not bool:
        raise ValueError('Standard Tier confirmation must be boolean')
    checked = int(clock()) if confirmed_standard else 0
    if confirmed_standard and checked <= 0:
        raise ValueError('invalid local confirmation time')
    return NetworkTierStatus(
        checked, identity.project_id, identity.zone, identity.instance_name,
        identity.instance_id, ('STANDARD',) if confirmed_standard else (),
        'operator_confirmed' if confirmed_standard else 'unknown',
    )
