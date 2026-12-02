"""Read-only comparison of normalized Cloud Billing usage snapshots.

Input is a complete replacement snapshot, not an additive transaction log.
All classifications require explicit reviewed SKU IDs, never SKU descriptions
or zero-dollar costs. Reported amounts do not alter the local quota ledger.
"""
from dataclasses import dataclass
from fractions import Fraction
import csv
import io
import re

from .accounting import GIB, _bytes

MAX_CSV = 4 * 1024 * 1024
MAX_ROWS = 100000
FIELDS = ('sku_id', 'pricing_unit', 'usage_amount')
_SKU = re.compile(r'[0-9A-F]{4}(?:-[0-9A-F]{4}){2}\Z')
_AMOUNT = re.compile(r'-?[0-9]{1,24}(?:\.[0-9]{1,18})?\Z')
_UNITS = {'By': 1, 'byte': 1, 'bytes': 1, 'GiBy': GIB, 'GiB': GIB, 'gibibyte': GIB}


@dataclass(frozen=True)
class UsageReport:
    standard_bytes: int
    google_service_bytes: int
    unknown_skus: tuple
    negative_adjustment: bool
    rows: int
    standard_seen: bool

    def reported_remaining(self, allowance_bytes=200 * GIB, *, scope_confirmed=False):
        """Informational only; None if classification or corrections are unclear."""
        allowance = _bytes(allowance_bytes, 'allowance_bytes')
        if scope_confirmed is not True or self.unknown_skus or self.negative_adjustment or not self.standard_seen:
            return None
        return max(0, allowance - self.standard_bytes)


def _sku_set(values):
    if not isinstance(values, (set, frozenset, tuple, list)):
        raise ValueError('SKU policy must be a collection')
    if any(not isinstance(value, str) or not _SKU.fullmatch(value) for value in values):
        raise ValueError('invalid SKU ID in policy')
    return frozenset(values)


def summarize_csv(payload, *, standard_skus, google_service_skus):
    """Parse an explicitly normalized, account/cycle-scoped usage report.

    This exact three-column CSV must be produced by a trusted operator query
    grouping by SKU and pricing unit. Scope/freshness are not proven by the CSV;
    callers must label the result as reported, not authoritative remaining quota.
    Negative adjustments are flagged; they never reduce the positive-use total.
    Unknown SKUs are surfaced and prevent remaining-allowance estimates.
    """
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_CSV:
        raise ValueError('invalid report size')
    standard = _sku_set(standard_skus)
    google = _sku_set(google_service_skus)
    if not standard or not google or standard & google:
        raise ValueError('SKU policies must be nonempty and disjoint')
    reader = csv.reader(io.StringIO(payload.decode('utf-8-sig'), newline=''), strict=True)
    if tuple(next(reader, ())) != FIELDS:
        raise ValueError('expected normalized usage CSV, not cost-only report')
    standard_total = Fraction(0)
    google_total = Fraction(0)
    unknown = set()
    seen = set()
    negative = False
    count = 0
    standard_seen = False
    for row in reader:
        count += 1
        if count > MAX_ROWS or len(row) != 3:
            raise ValueError('invalid usage report row')
        sku, unit, amount = row
        if not _SKU.fullmatch(sku) or not _AMOUNT.fullmatch(amount):
            raise ValueError('invalid SKU or usage quantity')
        if unit not in _UNITS:
            raise ValueError('unsupported pricing unit')
        if (sku, unit) in seen:
            raise ValueError('duplicate grouped usage row')
        seen.add((sku, unit))
        value = Fraction(amount) * _UNITS[unit]
        negative |= value < 0
        if sku in standard:
            standard_seen = True
            standard_total += max(Fraction(0), value)
        elif sku in google:
            google_total += max(Fraction(0), value)
        else:
            unknown.add(sku)
    # Conservative rounding: chargeable up, candidate Google service down.
    standard_bytes = -(-standard_total.numerator // standard_total.denominator)
    google_bytes = google_total.numerator // google_total.denominator
    return UsageReport(standard_bytes, google_bytes, tuple(sorted(unknown)), negative, count, standard_seen)
