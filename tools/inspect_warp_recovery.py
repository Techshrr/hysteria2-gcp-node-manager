"""Read-only inspection of a retained WARP runtime recovery directory.

Run from an independently reviewed checkout on an isolated/private copy of
the evidence, or after the operator has quiesced the installer. Never source
the record. No service calls, network, restore, key output, or deletion.
"""
import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path

FILES = ('wp.conf', 'wireproxy.service', 'hy2-warp-watchdog.sh',
         'hy2-warp-watchdog.service', 'hy2-warp-watchdog.timer')
UNITS = ('wireproxy.service', 'hy2-warp-watchdog.service', 'hy2-warp-watchdog.timer')
MAX_BACKUP = 8 * 1024 * 1024


def read_private(directory_fd, name, limit, mode=None):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        actual_mode = stat.S_IMODE(info.st_mode)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or actual_mode & 0o7022 or info.st_size > limit
                or (mode is not None and actual_mode != mode)):
            raise ValueError('unsafe recovery input')
        data = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
        if (len(data) > limit or len(data) != info.st_size or
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns) !=
                (info.st_size, info.st_mtime_ns, info.st_ctime_ns)):
            raise ValueError('unstable recovery input')
        return data, actual_mode


def load_evidence(directory, *, file_names=FILES, unit_names=UNITS):
    path = Path(directory)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('recovery directory must be caller-owned mode 0700')
        data, _ = read_private(fd, 'recovery.tsv', 4096, 0o600)
        if not data.endswith(b'\n'):
            raise ValueError('incomplete recovery record')
        rows = data.decode('ascii').split('\n')[:-1]
        if len(rows) != 9 or rows[0] != 'WARP_RUNTIME_RECOVERY_V1':
            raise ValueError('unsupported or incomplete recovery record')
        expected = {'recovery.tsv'}
        files = {}
        backups = {}
        for i, (name, row) in enumerate(zip(file_names, rows[1:6])):
            parts = row.split('\t')
            if parts == ['file', str(i), 'absent']:
                files[name] = 'absent'
                continue
            if (len(parts) != 5 or parts[:3] != ['file', str(i), 'present']
                    or not re.fullmatch(r'[0-7]{3,4}', parts[3])
                    or not re.fullmatch(r'[0-9a-f]{64}', parts[4])):
                raise ValueError('invalid recovery file record')
            payload, mode = read_private(fd, str(i), MAX_BACKUP)
            if mode != int(parts[3], 8) or hashlib.sha256(payload).hexdigest() != parts[4]:
                raise ValueError('backup integrity mismatch')
            files[name] = 'verified'
            backups[name] = (payload, mode)
            expected.add(str(i))
        units = {}
        for i, (name, row) in enumerate(zip(unit_names, rows[6:])):
            parts = row.split('\t')
            if len(parts) != 4 or parts[:2] != ['unit', name]:
                raise ValueError('invalid recovery unit record')
            enabled, active = parts[2:]
            allowed = ('absent', 'static') if i == 1 else ('absent', 'enabled', 'disabled')
            if enabled not in allowed or active not in ('active', 'inactive', 'failed'):
                raise ValueError('invalid recovery unit state')
            file_name = name
            if (enabled == 'absent') != (files[file_name] == 'absent') or (
                    enabled == 'absent' and active != 'inactive'):
                raise ValueError('inconsistent recovery unit state')
            units[name] = {'enabled': enabled, 'active': active}
        if set(os.listdir(fd)) != expected:
            raise ValueError('unexpected recovery directory contents')
        return {'schema': 1, 'backup_integrity': 'verified', 'files': files,
                'prior_unit_state': units, 'authenticity_verified': False,
                'live_state_verified': False, 'restore_authorized': False}, backups
    finally:
        os.close(fd)


def inspect(directory):
    return load_evidence(directory)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory')
    args = parser.parse_args()
    try:
        result = inspect(args.directory)
    except (OSError, ValueError):
        # Never print raw record, keys, hashes, or potentially sensitive paths.
        parser.exit(1, 'Recovery inspection refused: unsafe, incomplete or inconsistent evidence.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
