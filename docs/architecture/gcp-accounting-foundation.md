# GCP accounting foundation (development only)

Related: #1, #2. Upstream baseline: 4215ab8984ea1705fdcfcfa66433e1b88ae0b1d4 (Portal 2.78).

This first isolated slice does not alter existing installation, updates, UI, core configuration, quota enforcement or service startup. The private product repository identity is separate from upstream provenance and dependency artifact sources. Existing runtime update paths remain unchanged and must not be used as an independent product release yet.

## Accounting contract
- Per-cycle immutable integer byte totals: raw physical TX and candidate TX. Candidate bytes are a subset of raw bytes, never an automatic exemption or proof of billing treatment.
- Caller must provide validated, non-overlapping intervals in the same units and measurement scope. Invalid deltas raise; future collector must latch uncertainty on missing/invalid observations.
- Protective total remains raw TX. Threshold defaults to 195 GiB; uncertainty also recommends tripping. No actual service commands are executed.
- The caller owns sample identity, reset boundaries, boot/epoch continuity, persistent state, locking and deduplication. This module does not yet implement these; do not connect it to live enforcement before those contracts are tested.
- Account-wide remaining allowance and official SKU reconciliation are separate future components. No GCP API or external requests, no packet classifier, no live billing changes, no automatic exemptions.

## Release boundary
Keep MIT notices. Preserve baseline features and tests. Do not point the original updater at a private repository by blind string replacement. Separate product release manifests/signature verification and rollback from third-party core/AWG sources. Avoid putting repo-wide credentials on nodes. Installation and update integration require their own review.

## Tests
Run from repository root:
```sh
python3 -m unittest discover -s tests -p 'test_gcp_cycle_ledger.py' -v
```
Six targeted test cases: conservative accumulation, binary threshold, invalid types/ranges, latched uncertainty, integer precision, release identity. Full upstream suite and deployment tests are not yet run. No live network test is claimed.
