"""Read-only Linux TX sampling and conservative cycle transitions.

No route changes, service control or implicit baseline creation.
Optional Google network estimates never establish a billable SKU.
A collector failure must be latched by the caller before further enforcement.
"""
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
import re
import time
import threading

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
    google: tuple = None  # generation, per-interface before/after byte counters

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
        if self.google is not None:
            g = self.google
            if (type(g) is not tuple or len(g) != 3 or type(g[0]) is not str
                    or not re.fullmatch(r'[0-9a-f]{32}', g[0])
                    or any(type(row) is not tuple or len(row) != len(names) for row in g[1:])):
                raise ValueError('invalid Google estimate sample')
            for before, after in zip(g[1], g[2]):
                if _bytes(before, 'google before') > _bytes(after, 'google after'):
                    raise ValueError('Google estimate counter decreased')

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


class DefaultInterfacesChanged(RuntimeError):
    def __init__(self, available, message='GCP configured interfaces differ from default egress'):
        super().__init__(message)
        self.available = available


def read_guard_sample(names, *, route_reader=default_egress_interfaces,
                      sample_reader=read_sample):
    """Refuse incomplete or changing default-route coverage before accounting."""
    expected = sorted(names)
    actual = route_reader()
    if actual != expected:
        raise DefaultInterfacesChanged(actual)
    try:
        result = sample_reader(names)
    except FileNotFoundError:
        actual = route_reader()
        if actual != expected:
            raise DefaultInterfacesChanged(actual) from None
        raise
    actual = route_reader()
    if actual != expected:
        raise DefaultInterfacesChanged(actual, 'default egress changed during GCP sampling')
    return result


def renamed_cursor(previous, current):
    """Verify a complete same-boot ifindex mapping, retaining the original TX cursor."""
    by_index = {index: (name, tx) for name, index, tx in current.interfaces}
    names = {r[0] for r in current.interfaces}
    mono_delta = (current.monotonic_ns - previous.monotonic_ns) / 1_000_000_000
    wall_delta = current.timestamp - previous.timestamp
    if (previous.boot_id != current.boot_id or wall_delta < 0 or mono_delta <= 0
            or abs(wall_delta - mono_delta) > max(30.0, mono_delta * 0.001)
            or len(current.interfaces) != len(previous.interfaces)
            or len(by_index) != len(names)
            or {row[1] for row in previous.interfaces} != set(by_index)):
        raise ValueError('无法验证同次启动下全部出口的接口标识和计数器连续性')
    rows = []
    for old_name, index, tx in previous.interfaces:
        new_name, current_tx = by_index[index]
        if current_tx < tx or (old_name in names and new_name != old_name):
            raise ValueError('接口计数回退或接口名称与标识冲突')
        rows.append((new_name, index, tx))
    # Google counters use sorted device names. No new estimate across a rename.
    return replace(previous, interfaces=tuple(sorted(rows)), google=None)


@dataclass(frozen=True)
class CycleState:
    sample: Sample
    ledger: CycleLedger
    google_estimated_tx: int = 0

    def __post_init__(self):
        if not isinstance(self.sample, Sample) or not isinstance(self.ledger, CycleLedger):
            raise ValueError('invalid cycle state')
        if _bytes(self.google_estimated_tx, 'estimated Google TX') > self.ledger.raw_tx:
            raise ValueError('estimated Google TX exceeds raw TX')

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
            return CycleState(current, self.ledger.mark_uncertain(), self.google_estimated_tx)
        monotonic_delta_ns = current.monotonic_ns - previous.monotonic_ns
        if monotonic_delta_ns <= 0:
            return CycleState(current, self.ledger.mark_uncertain(), self.google_estimated_tx)
        wall_delta = current.timestamp - previous.timestamp
        monotonic_delta = monotonic_delta_ns / 1_000_000_000
        # Integer wall timestamps can differ by up to one second from the
        # monotonic interval. Allow a small NTP adjustment, but never let a
        # large forward jump silently roll the monthly ledger into a new cycle.
        tolerance = max(30.0, monotonic_delta * 0.001)
        if abs(wall_delta - monotonic_delta) > tolerance:
            return CycleState(current, self.ledger.mark_uncertain(), self.google_estimated_tx)
        next_cycle = cycle_key(current.timestamp)
        ledger = self.ledger if next_cycle == self.cycle else CycleLedger(uncertain=self.ledger.uncertain)
        estimated = self.google_estimated_tx if next_cycle == self.cycle else 0
        deltas = [new[2] - old[2] for old, new in zip(previous.interfaces, current.interfaces)]
        if any(delta < 0 for delta in deltas):
            return CycleState(current, ledger.mark_uncertain().observe(sum(max(0, d) for d in deltas)), estimated)
        return CycleState(current, ledger.observe(sum(deltas)), estimated + _estimated_google_delta(previous, current, deltas))

# Optional Google-service-network estimate. The official ranges identify a
# network population, NOT individual free products or billable SKUs. Never
# use this estimate in the default raw-TX protection mode.
_GOOGLE_TABLE = 'hy2_gcp_google_estimate'
_GOOGLE_PREFIX = 'hy2-google-estimate-v1:'
_GOOGLE_URLS = ('https://www.gstatic.com/ipranges/goog.json',
                'https://www.gstatic.com/ipranges/cloud.json')
_GOOGLE_MAX = 2 * 1024 * 1024
_GOOGLE_REFRESH = 24 * 3600
_GOOGLE_NEXT_RETRY = 0.0
_GOOGLE_REFRESH_LOCK = threading.Lock()


def google_service_ranges(google, cloud):
    """Compute the documented goog.json minus cloud.json, for IPv4 and IPv6.

    Never interpret ASN ownership or cloud-customer ranges as free traffic.
    Reject malformed/empty feeds rather than silently accepting a partial list.
    """
    import ipaddress
    import json

    def parse(payload):
        if type(payload) is not bytes or not 0 < len(payload) <= _GOOGLE_MAX:
            raise ValueError('invalid public IP feed size')
        obj = json.loads(payload)
        if type(obj) is not dict or type(obj.get('prefixes')) is not list or not 0 < len(obj['prefixes']) <= 8192:
            raise ValueError('invalid public IP feed')
        groups = {4: [], 6: []}
        for row in obj['prefixes']:
            if type(row) is not dict:
                raise ValueError('invalid public IP prefix')
            keys = set(row) & {'ipv4Prefix', 'ipv6Prefix'}
            if len(keys) != 1:
                raise ValueError('ambiguous public IP prefix')
            key = keys.pop()
            if type(row[key]) is not str:
                raise ValueError('invalid public IP prefix')
            network = ipaddress.ip_network(row[key], strict=True)
            if (not network.is_global or network.is_multicast or network.prefixlen == 0
                    or network.version != (4 if key == 'ipv4Prefix' else 6)):
                raise ValueError('nonpublic or inconsistent IP prefix')
            groups[network.version].append(network)
        if not all(groups.values()):
            raise ValueError('incomplete public IP feed')
        return {version: list(ipaddress.collapse_addresses(rows)) for version, rows in groups.items()}

    g, c = parse(google), parse(cloud)
    result = []
    for version in (4, 6):
        for base in g[version]:
            remaining = [base]
            for excluded in c[version]:
                if not base.overlaps(excluded):
                    continue
                new = []
                for part in remaining:
                    if not part.overlaps(excluded):
                        new.append(part)
                    elif excluded.subnet_of(part) and excluded != part:
                        new.extend(part.address_exclude(excluded))
                remaining = new
                if not remaining:
                    break
            result.extend(remaining)
            if len(result) > 8192:
                raise ValueError('too many public IP intervals')
    if not result:
        raise ValueError('empty Google service network result')
    return tuple(sorted(result, key=lambda net: (net.version, int(net.network_address), net.prefixlen)))


def _google_fetch(url):
    import subprocess
    if url not in _GOOGLE_URLS:
        raise ValueError('unapproved public IP feed')
    result = subprocess.run(['curl', '-q', '--fail', '--silent', '--show-error',
                             '--proto', '=https', '--noproxy', '*', '--connect-timeout', '3',
                             '--max-time', '6', '--max-filesize', str(_GOOGLE_MAX), url],
                            capture_output=True, timeout=8, check=True)
    return result.stdout


def _nft_run(*args, payload=None):
    import subprocess
    return subprocess.run(['nft', *args], input=payload, capture_output=True, timeout=4, check=True).stdout


def _google_ifaces(names):
    import hashlib
    if type(names) not in (list, tuple) or not 1 <= len(names) <= 8:
        raise ValueError('invalid physical interface set')
    if any(type(n) is not str or not _IFACE.fullmatch(n) or n in ('.', '..', 'lo') for n in names):
        raise ValueError('invalid physical interface')
    if len(set(names)) != len(names):
        raise ValueError('duplicate physical interface')
    names = tuple(sorted(names))
    return names, hashlib.sha256(','.join(names).encode('ascii')).hexdigest()[:24]


def _google_read_table(run=_nft_run):
    import json
    import subprocess
    try:
        raw = run('-j', 'list', 'table', 'netdev', _GOOGLE_TABLE)
    except subprocess.CalledProcessError:
        # Absence and read errors are both unavailable. Creating a table uses
        # nft create (never replaces an unknown table).
        return None
    if not 0 < len(raw) <= _GOOGLE_MAX:
        raise ValueError('invalid Google estimate table response')
    obj = json.loads(raw)
    rows = obj.get('nftables') if type(obj) is dict else None
    if type(rows) is not list or any(type(row) is not dict for row in rows):
        raise ValueError('invalid Google estimate table')
    tables = [row['table'] for row in rows if 'table' in row]
    if len(tables) != 1 or type(tables[0]) is not dict:
        raise ValueError('invalid Google estimate table owner')
    table = tables[0]
    marker = table.get('comment', '')
    m = re.fullmatch(_GOOGLE_PREFIX + r'([0-9a-f]{32}):([0-9]{1,12}):([0-9a-f]{24})', marker) if type(marker) is str else None
    if table.get('family') != 'netdev' or table.get('name') != _GOOGLE_TABLE or m is None:
        raise ValueError('foreign Google estimate table; refusing modification')
    return m.group(1), int(m.group(2)), m.group(3), rows


def _google_counter(names, *, run=_nft_run, clock=time.time):
    names, digest = _google_ifaces(names)
    table = _google_read_table(run)
    if table is None:
        return None
    epoch, expiry, actual_digest, rows = table
    now = int(clock())
    if actual_digest != digest or not now < expiry <= now + _GOOGLE_REFRESH + 60:
        return None
    counts = {}
    for row in rows:
        if 'counter' not in row:
            continue
        c = row['counter']
        if type(c) is not dict or c.get('family') != 'netdev' or c.get('table') != _GOOGLE_TABLE:
            raise ValueError('invalid Google estimate counter')
        name = c.get('name')
        if type(name) is not str or name in counts:
            raise ValueError('duplicate Google estimate counter')
        counts[name] = _bytes(c.get('bytes'), 'google estimate counter')
    if set(counts) != {'c' + str(i) for i in range(len(names))}:
        return None
    return epoch, tuple(counts['c' + str(i)] for i in range(len(names)))


def _google_rules(names, ranges, *, epoch, expiry, replace_owned=False):
    import ipaddress
    names, digest = _google_ifaces(names)
    if not re.fullmatch(r'[0-9a-f]{32}', epoch) or type(expiry) is not int or expiry <= 0:
        raise ValueError('invalid Google estimate generation')
    if any(not isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)) or not net.is_global or net.is_multicast or net.prefixlen == 0 for net in ranges):
        raise ValueError('invalid public network range')
    if not 0 < len(ranges) <= 8192:
        raise ValueError('invalid Google service network count')
    table = 'netdev ' + _GOOGLE_TABLE
    rules = ['delete table ' + table] if replace_owned else []
    rules.append('create table ' + table + ' { comment "' + _GOOGLE_PREFIX + epoch + ':' + str(expiry) + ':' + digest + '"; }')
    for version, typ in ((4, 'ipv4_addr'), (6, 'ipv6_addr')):
        elements = ', '.join(str(net) for net in ranges if net.version == version)
        if not elements:
            continue
        rules.append('add set ' + table + ' g' + str(version) + ' { type ' + typ + '; flags interval; elements = { ' + elements + ' }; }')
    for i, name in enumerate(names):
        chain, counter = 'egress' + str(i), 'c' + str(i)
        rules.append('add counter ' + table + ' ' + counter)
        rules.append('add chain ' + table + ' ' + chain + ' { type filter hook egress device "' + name + '" priority 100; policy accept; }')
        for version, keyword in ((4, 'ip'), (6, 'ip6')):
            if any(net.version == version for net in ranges):
                rules.append('add rule ' + table + ' ' + chain + ' ' + keyword + ' daddr @g' + str(version) + ' counter name ' + counter)
    return ('\n'.join(rules) + '\n').encode('ascii')


def refresh_google_counter(names, *, run=_nft_run, fetch=_google_fetch, clock=time.time):
    """Create/refresh only an owned counter table; no drops, NAT or routing."""
    import secrets
    if _google_counter(names, run=run, clock=clock) is not None:
        return
    existing = _google_read_table(run)
    ranges = google_service_ranges(*(fetch(url) for url in _GOOGLE_URLS))
    payload = _google_rules(names, ranges, epoch=secrets.token_hex(16),
                            expiry=int(clock()) + _GOOGLE_REFRESH, replace_owned=existing is not None)
    run('-f', '-', payload=payload)
    if _google_counter(names, run=run, clock=clock) is None:
        raise RuntimeError('Google estimate counters unavailable after refresh')


def read_google_estimate_sample(names, *, prepare=False, raw_reader=read_guard_sample,
                                counter_reader=_google_counter, refresh=refresh_google_counter):
    """Bracket the raw physical TX sample; missing estimates never reduce it."""
    global _GOOGLE_NEXT_RETRY
    if prepare and time.monotonic() >= _GOOGLE_NEXT_RETRY:
        def try_refresh():
            try:
                refresh(names)
            except Exception:
                pass  # No candidate credit until public evidence is available.
            finally:
                _GOOGLE_REFRESH_LOCK.release()
        if _GOOGLE_REFRESH_LOCK.acquire(blocking=False):
            _GOOGLE_NEXT_RETRY = time.monotonic() + 300
            try:
                threading.Thread(target=try_refresh, name='gcp-google-estimate-refresh', daemon=True).start()
            except Exception:
                _GOOGLE_REFRESH_LOCK.release()
    try:
        before = counter_reader(names)
    except Exception:
        before = None
    raw = raw_reader(names)
    try:
        after = counter_reader(names)
    except Exception:
        after = None
    if before is None or after is None or before[0] != after[0]:
        return raw
    try:
        return replace(raw, google=(before[0], before[1], after[1]))
    except (TypeError, ValueError):
        return raw


def _estimated_google_delta(previous, current, deltas):
    """Only credit the bracketed interval with same-generation per-NIC counters."""
    if previous.google is None or current.google is None:
        return 0
    if not 0 < current.monotonic_ns - previous.monotonic_ns <= 30_000_000_000:
        return 0
    old_epoch, _, old_after = previous.google
    new_epoch, new_before, _ = current.google
    if old_epoch != new_epoch:
        return 0
    candidates = [new - old for new, old in zip(new_before, old_after)]
    # A reset, mismatch or counter that exceeds raw TX loses the whole interval.
    if len(candidates) != len(deltas) or any(not 0 <= n <= raw for n, raw in zip(candidates, deltas)):
        return 0
    return sum(candidates)
