# GCP accounting foundation (development only)

Related: #1, #2. Upstream baseline: `yys9253462-gif/hysteria2-installer` at `4215ab8984ea1705fdcfcfa66433e1b88ae0b1d4` (Portal 2.78).

This is an independent product foundation, not an upstream portal patch. The upstream baseline files remain byte-for-byte unchanged. The independent code is not yet wired into installation, portal updates, UI, service startup or quota enforcement. Do not deploy it to the existing production node.

## Google Cloud billing facts that shape the design

- Premium Tier is the default. Standard Tier must be explicitly selected; a VM using it needs a regional external IP. Oregon (`us-west1`) is an eligible region. Changing an existing VM tier can require removing/recreating its external IP association, so this project must not change it automatically.
- Standard Tier has a separate free usage allowance described as 200 GiB/month. The current Network Service Tiers overview describes 200 GB per region, across projects, per SKU; the pricing page describes the first 200 GiB per month per billing account across all regions. These official pages do not state the scope identically. Until the account's actual SKU export and billing scope are reconciled, the software must not assume a universal per-node or per-region allowance.
- Do not confuse Standard Tier's 200 GiB allowance with Compute Engine Always Free's 1 GB/month outbound transfer benefit. Google explicitly says Always Free usage limits do not apply to Standard Tier. Never add these allowances together.
- Google monthly SKU pricing counters reset at 00:00 US/Canadian Pacific Time and observe daylight-saving changes. The local cycle key therefore uses `America/Los_Angeles`, not UTC or the VM's local timezone.
- Some traffic to specified Google products and same-region Google Cloud services is not billed as ordinary internet egress. A Linux interface TX counter cannot identify the billable SKU. Any future classification must use reviewed SKU IDs and billing scope, never destination-IP/DNS guesses.
- Cloud Billing usage data is delayed (typically within a day and sometimes more than 24 hours). It is for reconciliation, not a real-time safety meter. Local sampling is the fast protective signal; billing SKU data is the delayed financial reconciliation source.

Official references:
- [Network Service Tiers overview](https://docs.cloud.google.com/network-tiers/docs/overview)
- [Network pricing](https://cloud.google.com/vpc/network-pricing)
- [Free Google Cloud features and trial offer](https://docs.cloud.google.com/free/docs/free-cloud-features)
- [Pricing tiers and monthly reset time](https://docs.cloud.google.com/billing/docs/how-to/pricing-table)
- [Cloud Billing report data delays](https://docs.cloud.google.com/billing/docs/how-to/reports)
- [Compute Engine instance networkTier field](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/get)

## Implemented independent modules

### Accounting and collection

- `accounting.py`: exact integer-byte ledger. Raw TX remains the protective total; candidate bytes never reduce it. The 195 GiB default is a local conservative threshold, not a promise that a billing account cannot incur charges.
- `sampling.py`: read-only Linux `/sys/class/net/<iface>/statistics/tx_bytes` sampling using an explicit interface allowlist, ifindex and boot ID continuity, and Pacific-time monthly cycle keys. A delta crossing a cycle boundary is charged wholly to the new cycle (conservative overcount). Reboot, interface replacement, counter rollback or clock rollback latches uncertainty.
- `state_store.py`: private mode-0700 state directory, mode-0600 files, non-blocking process lock, bounded strict JSON, atomic replace and fsync. Missing/corrupt state never creates a zero baseline. Collector exceptions latch uncertainty; lock/load/save failures propagate so a future enforcement adapter must fail closed.

The TX counter is intentionally not represented as exact billable bytes: it can include traffic that is not billed as Standard Tier internet egress and excludes account usage from other projects or VMs. The explicit interface list and full account scope must be configured/verified before enforcement is considered.

### GCP discovery and billing reconciliation

- `discovery.py` is opt-in and read-only. It verifies Compute Engine identity using a fixed allowlist of metadata paths, including the instance name needed for the resource API. It never requests service-account tokens and deliberately reports `network_tier=None`.
- `compute_api.py` is a separate explicit opt-in read-only integration. It requests an in-memory OAuth token scoped to `compute.readonly`, then calls only the fixed Compute Engine `instances.get` endpoint for the discovered project/zone/instance. It validates resource identity and reports only `accessConfigs[].networkTier` / `ipv6AccessConfigs[].networkTier`; absent or mixed values are not guessed. It does not change a VM, create credentials, persist tokens, infer free-tier eligibility or enable billing APIs. The attached service account must independently have only the required `compute.instances.get` permission and an appropriate `compute.readonly` scope; insufficient scope/IAM fails closed.
- `reconcile.py` accepts a bounded, normalized three-column CSV grouped by exact SKU ID and unit. Unknown SKUs, negative adjustments, or missing Standard Tier rows prevent a remaining-allowance estimate. The caller must pass the allowance explicitly and confirm that the export covers the correct billing account, usage month, SKU set and required project/region scope. This is still a manual assertion, not authenticated billing integration. Results never alter the local ledger.

The Compute Engine read-only instance API is called only when `read_network_tier()` is explicitly invoked. No Cloud Billing API is called, no billing data is fetched automatically, and no traffic is exempted.

### Release integrity

- `release_build.py` builds a deterministic unsigned bundle from a full immutable Git commit and regular Git blobs only.
- `release_bundle.py` verifies a bounded manifest and ZIP without extracting or executing files.
- `signature.py` verifies Ed25519 signatures against an out-of-band pinned public-key digest using OpenSSL. No production signing key is present. These modules are not connected to the existing updater or installer.

## CI validation

- Focused GCP workflow: `python3 -m unittest discover -s tests -p 'test_gcp_*.py' -v`, Python module AST parse, real immutable-commit unsigned bundle build, and a read-only live sysfs sampling smoke test.
- The inherited upstream CI runs the full shell / portal / certificate / AmneziaWG / Python regression suite.
- On commit `eb7418f948f80886865a77de0301b1b8c1dc40f0`, the focused suite passed 47/47 tests and the inherited upstream suite passed 2,764 tests (2 skipped). These results do not cover later commits until CI reruns.
- No live GCP billing API, Standard Tier change, actual egress enforcement, installer upgrade, UI integration, or production deployment has been tested.

## Release boundary

Keep the MIT license and notices. Preserve all upstream features. Do not point the original updater at the private repository by blind string replacement. Product releases, Hysteria core, AWG artifacts and upstream portal updates must have distinct source identities and integrity policies. Never place a repository-wide write token on a node. Installer and update integration require separate review, rollback design and end-to-end tests.
