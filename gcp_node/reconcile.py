"""Read-only comparison of normalized Cloud Billing usage snapshots.

Input is a complete replacement snapshot, not an additive transaction log.
All classifications require explicit reviewed SKU IDs, never SKU descriptions
or zero-dollar costs. Reported amounts do not alter the local quota ledger.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
import argparse
import base64
import os
from pathlib import Path
import stat
import tempfile
import hashlib
import json
import time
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

    def reported_remaining(self, allowance_bytes, *, scope_confirmed=False):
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


# Explicitly normalized account-wide usage export, independent of local ledger.
# Positive and negative quantities are separate: netting corrections upstream
# would conceal uncertainty and could falsely inflate the estimated allowance.
ACCOUNT_FIELDS = ('billing_account_id', 'project_id', 'sku_id', 'pricing_unit',
                  'positive_usage', 'negative_usage')
ACCOUNT_SCOPE = 'all_projects_all_regions'
REPORT_AGE_SECONDS = 24 * 3600
MAX_METADATA = 65536
_ACCOUNT = re.compile(r'[A-Z0-9]{6}(?:-[A-Z0-9]{6}){2}\Z')
_PROJECT = re.compile(r'[a-z][a-z0-9-]{4,28}[a-z0-9]\Z')
_MONTH = re.compile(r'20[0-9]{2}-(?:0[1-9]|1[0-2])\Z')
_DIGEST = re.compile(r'[0-9a-f]{64}\Z')
_PACIFIC = ZoneInfo('America/Los_Angeles')
# Deliberately conservative across regions; not a promise of free service.
ACCOUNT_ALLOWANCE = 200 * GIB


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


def _json_input(payload):
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_METADATA:
        raise ValueError('invalid account reconciliation metadata size')
    result = json.loads(payload.decode('utf-8'), object_pairs_hook=_object)
    if type(result) is not dict:
        raise ValueError('expected JSON object')
    return result


def _month_window(month):
    if type(month) is not str or not _MONTH.fullmatch(month):
        raise ValueError('invalid usage month')
    year, number = map(int, month.split('-'))
    start = datetime(year, number, 1, tzinfo=_PACIFIC)
    end = datetime(year + (number == 12), number % 12 + 1, 1, tzinfo=_PACIFIC)
    return int(start.timestamp()), int(end.timestamp())


def _epoch(value, name):
    if type(value) is not int or not 0 < value <= 4102444800:
        raise ValueError('invalid ' + name)
    return value


def _ceil(value):
    return -(-value.numerator // value.denominator)


def reconcile_account(csv_payload, metadata_payload, policy_payload, *,
                      expected_account, expected_month, now=None):
    """Return a conservative, operator-declared account usage report.

    No cloud requests, credentials, service actions, writes or quota changes.
    CSV and separately reviewed policy are digest-bound to the metadata, which
    is NOT an authenticated Google statement. The operator must independently
    verify scope and source. All remaining amounts are informational only.
    """
    if type(expected_account) is not str or not _ACCOUNT.fullmatch(expected_account):
        raise ValueError('invalid expected billing account ID')
    start, end = _month_window(expected_month)
    current = _epoch(int(time.time()) if now is None else now, 'evaluation timestamp')
    meta = _json_input(metadata_payload)
    policy = _json_input(policy_payload)
    if (set(meta) != {'schema', 'account', 'month', 'scope', 'complete',
                      'coverage_start', 'coverage_end', 'generated_at',
                      'export_watermark', 'csv_sha256', 'policy_sha256'}
            or type(meta['schema']) is not int or meta['schema'] != 1
            or meta['account'] != expected_account or meta['month'] != expected_month
            or meta['scope'] not in (ACCOUNT_SCOPE, 'partial')
            or type(meta['complete']) is not bool):
        raise ValueError('invalid account export metadata or account/month mismatch')
    if (set(policy) != {'schema', 'account', 'month', 'standard_skus', 'google_service_skus'}
            or type(policy['schema']) is not int or policy['schema'] != 1
            or policy['account'] != expected_account or policy['month'] != expected_month):
        raise ValueError('invalid reviewed SKU policy or account/month mismatch')
    if type(csv_payload) is not bytes or not 0 < len(csv_payload) <= MAX_CSV:
        raise ValueError('invalid account usage CSV size')
    for field, payload in (('csv_sha256', csv_payload), ('policy_sha256', policy_payload)):
        if (type(meta[field]) is not str or not _DIGEST.fullmatch(meta[field])
                or hashlib.sha256(payload).hexdigest() != meta[field]):
            raise ValueError('account export digest mismatch: ' + field)
    covered_start = _epoch(meta['coverage_start'], 'coverage_start')
    covered_end = _epoch(meta['coverage_end'], 'coverage_end')
    generated = _epoch(meta['generated_at'], 'generated_at')
    watermark = _epoch(meta['export_watermark'], 'export_watermark')
    if not start <= covered_start < covered_end <= min(end, generated) or not watermark <= generated <= current:
        raise ValueError('invalid account export timestamps')
    standard = _sku_set(policy['standard_skus'])
    google = _sku_set(policy['google_service_skus'])
    if (not standard or standard & google
            or len(standard) != len(policy['standard_skus'])
            or len(google) != len(policy['google_service_skus'])):
        raise ValueError('SKU policy must contain unique, disjoint reviewed IDs')
    reader = csv.reader(io.StringIO(csv_payload.decode('utf-8-sig'), newline=''), strict=True)
    if tuple(next(reader, ())) != ACCOUNT_FIELDS:
        raise ValueError('expected normalized account usage CSV')
    seen = set()
    unknown = set()
    projects = {}
    standard_total = Fraction(0)
    google_total = Fraction(0)
    negative = False
    standard_seen = False
    count = 0
    for row in reader:
        count += 1
        if count > MAX_ROWS or len(row) != len(ACCOUNT_FIELDS):
            raise ValueError('invalid account usage row')
        account, project, sku, unit, positive, correction = row
        if account != expected_account or (project and not _PROJECT.fullmatch(project)):
            raise ValueError('account/project mismatch in usage row')
        if not _SKU.fullmatch(sku) or unit not in _UNITS:
            raise ValueError('invalid SKU or pricing unit')
        if not _AMOUNT.fullmatch(positive) or not _AMOUNT.fullmatch(correction):
            raise ValueError('invalid usage quantity')
        pos = Fraction(positive) * _UNITS[unit]
        neg = Fraction(correction) * _UNITS[unit]
        if pos < 0 or neg > 0:
            raise ValueError('positive and negative usage must be separated')
        key = (project, sku, unit)
        if key in seen:
            raise ValueError('duplicate grouped account usage row')
        seen.add(key)
        negative |= neg < 0
        values = projects.setdefault(project, [Fraction(0), Fraction(0)])
        if sku in standard:
            standard_seen = True
            standard_total += pos
            values[0] += pos
        elif sku in google:
            google_total += pos
            values[1] += pos
        else:
            unknown.add(sku)
    report_month = datetime.fromtimestamp(current, timezone.utc).astimezone(_PACIFIC).strftime('%Y-%m')
    blockers = []
    if meta['scope'] != ACCOUNT_SCOPE or not meta['complete'] or covered_start != start:
        blockers.append('incomplete_or_unconfirmed_account_scope')
    if expected_month != report_month:
        blockers.append('not_current_usage_month')
    if current - covered_end > REPORT_AGE_SECONDS or current - watermark > REPORT_AGE_SECONDS:
        blockers.append('stale_usage_or_export_watermark')
    if unknown:
        blockers.append('unreviewed_skus')
    if negative:
        blockers.append('negative_usage_adjustments')
    if not standard_seen:
        blockers.append('no_standard_usage_evidence')
    standard_bytes = _ceil(standard_total)
    google_bytes = google_total.numerator // google_total.denominator
    return {
        'schema': 1,
        'account_scope': 'operator_declared_account_wide' if meta['scope'] == ACCOUNT_SCOPE else 'partial',
        'account': expected_account, 'usage_month': expected_month,
        'usage_timezone': 'America/Los_Angeles',
        'coverage_start': covered_start, 'coverage_end': covered_end,
        'generated_at': generated, 'export_watermark': watermark,
        'evaluated_at': current, 'csv_sha256': meta['csv_sha256'],
        'policy_sha256': meta['policy_sha256'],
        'reported_standard_bytes': standard_bytes,
        'reported_google_service_bytes': google_bytes,
        'conservative_account_allowance_bytes': ACCOUNT_ALLOWANCE,
        'reported_remaining_bytes': None if blockers else max(0, ACCOUNT_ALLOWANCE - standard_bytes),
        'authoritative_billing_remaining_bytes': None,
        'unknown_skus': sorted(unknown), 'negative_adjustment': negative,
        'estimate_blockers': blockers, 'rows': count,
        'projects': [{'project_id': project or None, 'standard_bytes': _ceil(values[0]),
                      'google_service_bytes': values[1].numerator // values[1].denominator}
                     for project, values in sorted(projects.items())],
        'source_authenticated_by_google': False,
        'local_quota_changed': False, 'eligible_for_automatic_quota_release': False,
        'warning': ('Operator-supplied usage snapshot; export latency, omitted data, '
                    'pricing scope and corrections can change actual billing. No local '
                    'traffic deduction, quota reset or free-service guarantee.'),
    }


REPORT_FILE = 'gcp-account-report.json'
MAX_PUBLISHED = 6 * 1024 * 1024


def _private_parent(directory):
    root = Path(directory).absolute()
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('billing report directory must be owner-only')
    return root


def _read_published(root):
    fd = os.open(root / REPORT_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > MAX_PUBLISHED):
            raise ValueError('unsafe billing report file')
        data = handle.read(MAX_PUBLISHED + 1)
    if not 0 < len(data) <= MAX_PUBLISHED:
        raise ValueError('invalid published report size')
    return data


def publish_account_snapshot(directory, csv_payload, metadata_payload, policy_payload,
                             *, expected_account, expected_month, now=None):
    """Explicit local operator publication; no cloud request or quota change.

    The private directory's ancestors must be trusted. One file atomically
    replaces the full report, not an additive ledger. No credentials stored.
    """
    root = _private_parent(directory)
    report = reconcile_account(csv_payload, metadata_payload, policy_payload,
                               expected_account=expected_account, expected_month=expected_month, now=now)
    payload = json.dumps({'schema': 1, 'account': expected_account, 'month': expected_month,
                          'csv': base64.b64encode(csv_payload).decode('ascii'),
                          'metadata': base64.b64encode(metadata_payload).decode('ascii'),
                          'policy': base64.b64encode(policy_payload).decode('ascii')},
                         separators=(',', ':')).encode('ascii')
    if len(payload) > MAX_PUBLISHED:
        raise ValueError('published report exceeds size limit')
    if os.path.lexists(root / REPORT_FILE):
        _read_published(root)
    fd, temp = tempfile.mkstemp(prefix='.gcp-report-', dir=root)
    try:
        with os.fdopen(fd, 'wb') as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, root / REPORT_FILE)
        dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass
    return report


def read_account_summary(directory, *, now=None):
    """Revalidate the published source on read; expose no account/project IDs.

    Invalid/stale reports cannot change or disrupt the local traffic guard.
    No report is a verified bill or an input to automatic enforcement.
    """
    try:
        root = _private_parent(directory)
        raw = _read_published(root)
        obj = json.loads(raw.decode('ascii'), object_pairs_hook=_object)
        if (type(obj) is not dict or set(obj) != {'schema', 'account', 'month', 'csv', 'metadata', 'policy'}
                or type(obj['schema']) is not int or obj['schema'] != 1
                or any(type(obj[k]) is not str for k in ('account', 'month', 'csv', 'metadata', 'policy'))):
            raise ValueError('invalid published report')
        report = reconcile_account(
            *(base64.b64decode(obj[k], validate=True) for k in ('csv', 'metadata', 'policy')),
            expected_account=obj['account'], expected_month=obj['month'], now=now)
        fields = ('usage_month', 'account_scope', 'coverage_end', 'export_watermark',
                  'reported_standard_bytes', 'reported_google_service_bytes',
                  'conservative_account_allowance_bytes', 'reported_remaining_bytes',
                  'estimate_blockers', 'source_authenticated_by_google',
                  'eligible_for_automatic_quota_release')
        return {'status': 'reported', **{key: report[key] for key in fields}}
    except FileNotFoundError:
        return {'status': 'not_imported'}
    except (OSError, ValueError, csv.Error, RecursionError, OverflowError):
        return {'status': 'invalid'}


def main(argv=None):
    """Offline report only. Never enable an export or execute a cloud query."""
    from .release_stage import read_regular
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('csv', 'metadata', 'policy', 'account', 'month'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--publish-directory', help='explicitly publish a replacement report in a private local node directory')
    args = parser.parse_args(argv)
    try:
        inputs = (read_regular(args.csv, MAX_CSV), read_regular(args.metadata, MAX_METADATA),
                  read_regular(args.policy, MAX_METADATA))
        expected = dict(expected_account=args.account, expected_month=args.month)
        if args.publish_directory:
            result = publish_account_snapshot(args.publish_directory, *inputs, **expected)
        else:
            result = reconcile_account(*inputs, **expected)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, 'Account reconciliation refused: ' + str(error) + '\n')
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
