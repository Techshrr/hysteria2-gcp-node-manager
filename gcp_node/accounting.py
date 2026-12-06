"""Conservative per-cycle accounting; not a cloud billing classifier.

Only validated byte deltas from an external collector may be supplied.
Candidate traffic is informational and never reduces the protective total.
"""
from dataclasses import dataclass, replace

GIB = 1024 ** 3
DEFAULT_LIMIT_BYTES = 195 * GIB


def _bytes(value: int, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f'{name} must be a nonnegative integer byte count')
    return value


@dataclass(frozen=True)
class CycleLedger:
    raw_tx: int = 0
    candidate_tx: int = 0
    uncertain: bool = False

    def __post_init__(self) -> None:
        _bytes(self.raw_tx, 'raw_tx')
        _bytes(self.candidate_tx, 'candidate_tx')
        if self.candidate_tx > self.raw_tx:
            raise ValueError('candidate traffic exceeds raw traffic')
        if type(self.uncertain) is not bool:
            raise ValueError('uncertain must be boolean')

    def observe(self, raw_delta: int, candidate_delta: int = 0) -> 'CycleLedger':
        """Add one validated, non-overlapping interval in the same byte units."""
        raw = _bytes(raw_delta, 'raw_delta')
        candidate = _bytes(candidate_delta, 'candidate_delta')
        if candidate > raw:
            raise ValueError('candidate delta exceeds raw delta')
        return replace(self, raw_tx=self.raw_tx + raw,
                       candidate_tx=self.candidate_tx + candidate)

    def mark_uncertain(self) -> 'CycleLedger':
        """Latch incomplete measurements; subsequent samples cannot clear it."""
        return replace(self, uncertain=True)

    @property
    def protective_tx(self) -> int:
        return self.raw_tx

    def should_trip(self, limit_bytes: int = DEFAULT_LIMIT_BYTES) -> bool:
        limit = _bytes(limit_bytes, 'limit_bytes')
        if limit == 0:
            raise ValueError('limit must be positive')
        return self.uncertain or self.protective_tx >= limit
