"""Read-only Linux TX sampling and conservative cycle transitions.

No route changes, classification, service control or implicit baseline creation.
A collector failure must be latched by the caller before further enforcement.
"""
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
import re
import time

from .accounting import CycleLedger, _bytes

PACIFIC = ZoneInfo('America/Los_Angeles')
_IFACE = re.compile(r'[A-Za-z0-9_.-]{1,15}\Z')
_BOOT = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z')


def cycle_key(timestamp):
    _bytes(timestamp, 'timestamp')
    return datetime.fromtimestamp(timestamp, timezone.utc).astimezone(PACIFIC).strftime('%Y-%m')


@dataclass(frozen=True)
class Sample:
    timestamp: int
    boot_id: str
    interfaces: tuple  # sorted (name, ifindex, tx_bytes) tuples
    monotonic_ns: int  # same-boot clock used to detect wall-clock jumps

    def __post_init__(self):
        cycle_key(self.timestamp)
        if _bytes(self.monotonic_ns, 'monotonic_ns') == 0:
            raise ValueError('monotonic_ns must be positive')
        if not isinstance(self.boot_id, str) or not _BOOT.fullmatch(self.boot_id):
            raise ValueError('invalid boot identity')
        if type(self.interfaces) is not tuple or not self.interfaces:
            raise ValueError('interfaces must be a nonempty tuple')
        names = []
        for row in self.interfaces:
            if type(row) is not tuple or len(row) != 3:
                raise ValueError('invalid interface row')
            name, index, tx = row
            if not isinstance(name, str) or not _IFACE.fullmatch(name) or name in ('.', '..', 'lo'):
                raise ValueError('invalid interface name')
            if _bytes(index, 'ifindex') == 0:
                raise ValueError('ifindex must be positive')
            _bytes(tx, 'tx_bytes')
            names.append(name)
        if names != sorted(set(names)):
            raise ValueError('interfaces must be unique and sorted')

    @property
    def identity(self):
        return tuple((name, index) for name, index, _ in self.interfaces)


def _number(path):
    value = path.read_text(encoding='ascii').strip()
    if not re.fullmatch(r'[0-9]+', value):
        raise ValueError('invalid counter')
    return int(value)


def read_sample(names, *, sys_net=Path('/sys/class/net'), boot_file=Path('/proc/sys/kernel/random/boot_id'),
                clock=time.time, monotonic_clock=time.monotonic_ns):
    """Explicit interface allowlist; fail on unstable identity or missing data."""
    if not isinstance(names, (list, tuple)) or not names:
        raise ValueError('configure at least one egress interface')
    if any(not isinstance(n, str) or not _IFACE.fullmatch(n) or n in ('.', '..', 'lo') for n in names):
        raise ValueError('invalid interface name')
    if len(set(names)) != len(names):
        raise ValueError('duplicate interface')
    boot = boot_file.read_text(encoding='ascii').strip()
    rows = []
    for name in sorted(names):
        root = sys_net / name
        index = _number(root / 'ifindex')
        tx = _number(root / 'statistics' / 'tx_bytes')
        if index != _number(root / 'ifindex'):
            raise RuntimeError('interface changed during sample')
        rows.append((name, index, tx))
    if boot != boot_file.read_text(encoding='ascii').strip():
        raise RuntimeError('boot changed during sample')
    timestamp = int(clock())
    monotonic_ns = int(monotonic_clock())
    return Sample(timestamp, boot, tuple(rows), monotonic_ns)


def default_egress_interfaces(*, ipv4=Path('/proc/net/route'),
                              ipv6=Path('/proc/net/ipv6_route')):
    """Conservatively enumerate visible, usable IPv4/IPv6 default interfaces.

    Both route files must be readable. Ignore the kernel's reject/unreachable
    defaults, but do not silently discard a usable tunnel or secondary default.
    This is not a full policy-routing or cloud-SKU classifier.
    """
    names = set()
    rows = ipv4.read_text(encoding='ascii').splitlines()
    if not rows or rows[0].split()[:2] != ['Iface', 'Destination']:
        raise ValueError('invalid IPv4 route table')
    for line in rows[1:]:
        fields = line.split()
        if len(fields) != 11:
            raise ValueError('invalid IPv4 route row')
        name, destination, _, flags = fields[:4]
        if destination == '00000000' and fields[7] == '00000000':
            flags = int(flags, 16)
            if flags & 1 and not flags & 0x200:
                names.add(name)
    for line in ipv6.read_text(encoding='ascii').splitlines():
        fields = line.split()
        if len(fields) != 10:
            raise ValueError('invalid IPv6 route row')
        if fields[0] == '0' * 32 and fields[1] == '00':
            flags = int(fields[8], 16)
            if flags & 1 and not flags & 0x200:
                names.add(fields[9])
    if not names or any(not _IFACE.fullmatch(n) or n in ('.', '..', 'lo')
                        for n in names):
        raise RuntimeError('usable default egress interfaces unavailable or unsafe')
    return sorted(names)


def read_guard_sample(names, *, route_reader=default_egress_interfaces,
                      sample_reader=read_sample):
    """Refuse incomplete or changing default-route coverage before accounting."""
    expected = sorted(names)
    if route_reader() != expected:
        raise RuntimeError('GCP configured interfaces differ from default egress')
    result = sample_reader(names)
    if route_reader() != expected:
        raise RuntimeError('default egress changed during GCP sampling')
    return result


@dataclass(frozen=True)
class CycleState:
    sample: Sample
    ledger: CycleLedger

    def __post_init__(self):
        if not isinstance(self.sample, Sample) or not isinstance(self.ledger, CycleLedger):
            raise ValueError('invalid cycle state')

    @property
    def cycle(self):
        return cycle_key(self.sample.timestamp)

    def failed(self):
        return replace(self, ledger=self.ledger.mark_uncertain())

    def advance(self, current):
        """Advance once; ambiguity latches uncertainty, never reduces protection.

        A delta spanning a month boundary is assigned to the new cycle in full.
        Reboot or interface replacement loses continuity and requires review.
        """
        if not isinstance(current, Sample):
            raise ValueError('invalid sample')
        previous = self.sample
        if current.timestamp < previous.timestamp:
            return self.failed()
        if current == previous:
            return self
        # A reboot or interface replacement breaks continuity regardless of the
        # wall clock. Keep the old protective total and latch uncertainty.
        if current.boot_id != previous.boot_id or current.identity != previous.identity:
            return CycleState(current, self.ledger.mark_uncertain())
        monotonic_delta_ns = current.monotonic_ns - previous.monotonic_ns
        if monotonic_delta_ns <= 0:
            return CycleState(current, self.ledger.mark_uncertain())
        wall_delta = current.timestamp - previous.timestamp
        monotonic_delta = monotonic_delta_ns / 1_000_000_000
        # Integer wall timestamps can differ by up to one second from the
        # monotonic interval. Allow a small NTP adjustment, but never let a
        # large forward jump silently roll the monthly ledger into a new cycle.
        tolerance = max(30.0, monotonic_delta * 0.001)
        if abs(wall_delta - monotonic_delta) > tolerance:
            return CycleState(current, self.ledger.mark_uncertain())
        next_cycle = cycle_key(current.timestamp)
        ledger = self.ledger if next_cycle == self.cycle else CycleLedger(uncertain=self.ledger.uncertain)
        deltas = [new[2] - old[2] for old, new in zip(previous.interfaces, current.interfaces)]
        if any(delta < 0 for delta in deltas):
            return CycleState(current, ledger.mark_uncertain().observe(sum(max(0, d) for d in deltas)))
        return CycleState(current, ledger.observe(sum(deltas)))
