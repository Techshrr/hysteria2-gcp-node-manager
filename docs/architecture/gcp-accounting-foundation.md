# GCP accounting foundation (development only)

Related: #1, #2. Upstream baseline: `yys9253462-gif/hysteria2-installer` at `4215ab8984ea1705fdcfcfa66433e1b88ae0b1d4` (Portal 2.78).

This is an independent product foundation, not an upstream portal patch. The upstream baseline files remain byte-for-byte unchanged. The GCP runtime is now wired into the authenticated portal UI, API and 5-second fail-closed quota worker; it is opt-in and protects only the selected instance-local physical TX counters. It does not classify billable SKUs, deduct Google-service candidate traffic or report billing-account remaining allowance. The signed fresh-host handoff is experimental; a production-grade product updater, migration path and rollback transaction are still incomplete. Do not deploy it to the existing production node.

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
- `sampling.py`: read-only Linux `/sys/class/net/<iface>/statistics/tx_bytes` sampling using an explicit interface allowlist, ifindex, boot ID and same-boot monotonic-clock continuity, with Pacific-time monthly cycle keys. A delta crossing a verified cycle boundary is charged wholly to the new cycle (conservative overcount). Reboot, interface replacement, counter rollback, wall-clock rollback or a material wall/monotonic clock jump latches uncertainty; a clock jump cannot silently reset the monthly ledger.
- `state_store.py`: private mode-0700 state directory, mode-0600 files, non-blocking process lock, bounded strict JSON, atomic replace and fsync. Missing/corrupt state never creates a zero baseline. Collector exceptions latch uncertainty; lock/load/save failures propagate so a future enforcement adapter must fail closed.

The TX counter is intentionally not represented as exact billable bytes: it can include traffic that is not billed as Standard Tier internet egress and excludes account usage from other projects or VMs. The explicit interface list and full account scope must be configured/verified before enforcement is considered.

### GCP discovery and billing reconciliation

- `discovery.py` is opt-in and read-only. It verifies Compute Engine identity using a fixed allowlist of metadata paths, including the instance name needed for the resource API. It never requests service-account tokens and deliberately reports `network_tier=None`.
- `compute_api.py` is a separate explicit opt-in read-only integration. It requests an in-memory OAuth token explicitly downscoped with `enforce_scopes=true` to `compute.readonly` (which must be among the VM's configured scopes), then calls only the fixed Compute Engine `instances.get` endpoint for the discovered project/zone/instance. It validates resource identity and reports only `accessConfigs[].networkTier` / `ipv6AccessConfigs[].networkTier`; absent or mixed values are not guessed. It does not change a VM, create credentials, persist tokens, infer free-tier eligibility or enable billing APIs. The attached service account must independently have only the required `compute.instances.get` permission and an appropriate `compute.readonly` scope; insufficient scope/IAM fails closed.
- `reconcile.py` accepts a bounded, normalized three-column CSV grouped by exact SKU ID and unit. Unknown SKUs, negative adjustments, or missing Standard Tier rows prevent a remaining-allowance estimate. The caller must pass the allowance explicitly and confirm that the export covers the correct billing account, usage month, SKU set and required project/region scope. This is still a manual assertion, not authenticated billing integration. Results never alter the local ledger.

The Compute Engine read-only instance API is called only when `read_network_tier()` is explicitly invoked. No Cloud Billing API is called, no billing data is fetched automatically, and no traffic is exempted.

### Release integrity

- `release_build.py` builds a deterministic unsigned bundle from a full immutable Git commit and regular Git blobs only.
- `release_bundle.py` verifies a bounded manifest and ZIP without extracting or executing files.
- `signature.py` verifies Ed25519 signatures against an out-of-band pinned public-key digest using OpenSSL.
- `release_stage.py` verifies and stages a complete package without execution. `release_install.py` has an experimental fresh-host handoff that invokes the product installer only after signature and host checks. No production signing key or published signed release exists; an in-place product updater, data migration and tested rollback transaction remain open.

## CI validation

- Focused GCP workflow: `python3 -m unittest discover -s tests -p 'test_gcp_*.py' -v`, Python module AST parse, real immutable-commit unsigned bundle build, and a read-only live sysfs sampling smoke test.
- The inherited upstream CI runs the full shell / portal / certificate / AmneziaWG / Python regression suite.
- On commit `c8749597d5e969118068ea388529ba253178702c`, the inherited full regression suite passed 2,799 tests (2 skipped); the GCP foundation workflow passed its 80-test focused suite and 6 additional installer/release regression tests. These CI results do not constitute a real GCP billing reconciliation or a real host installation test.
- The portal UI, authenticated configuration API, startup worker and fail-closed suspension adapter are wired in code and covered by focused integration/regression checks. The production installer/updater, migration/rollback, metadata isolation on a disposable Linux host, live GCP SKU reconciliation and production deployment remain unverified.

## Proxy egress / metadata isolation audit

- Hysteria 2 legacy ACL rules reject `169.254.0.0/16` and `fc00::/7`. Hysteria's documented server behavior resolves domain destinations before matching IP rules, so the metadata IPv4 endpoint `169.254.169.254` and IPv6-only endpoint `fd20:ce::254` are covered for domain requests as well as literal IPs.
- Xray-managed Reality, VMess and VLESS Encryption use `IPIfNonMatch` plus a blackhole route for the same private/link-local ranges. sing-box AnyTLS and TUIC apply a `resolve` route action before the `ip_cidr` reject rule.
- GOST's built-in bypass matches literal destination addresses and domain strings, but its documentation explicitly states that CIDR rules do not resolve a domain to an IP for matching. The config explicitly blocks Google's documented metadata hostnames (`metadata.google.internal`, `metadata.goog`) and retains IPv4/IPv6 link-local/private CIDRs. The GOST systemd unit now additionally applies `IPAddressDeny=169.254.0.0/16 fc00::/7`, a cgroup-BPF address filter intended to cover arbitrary hostnames after resolution, and both installer and portal unit writers are regression-locked to the same policy. This is a code-level mitigation only: supported kernel/cgroup/systemd behavior and an actual DNS-rebinding connection attempt still require a disposable Linux integration test. Do not claim complete GOST SSRF isolation or production readiness until that test passes.
- Google documents the metadata server at `169.254.169.254` and, for IPv6-only instances, `fd20:ce::254`; both are sensitive because metadata requests do not require a separate authorization token at the HTTP transport layer, and OAuth access tokens can be retrieved from the metadata service.

References: [Hysteria 2 ACL domain/IP matching](https://hysteria.network/docs/advanced/ACL/), [GOST bypass matching limitations](https://v3.gost.run/en/concepts/bypass/), [Google metadata endpoints](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata).

## Release boundary

Keep the MIT license and notices. Preserve all upstream features. Do not point the original updater at the private repository by blind string replacement. Product releases, Hysteria core, AWG artifacts and upstream portal updates must have distinct source identities and integrity policies. Never place a repository-wide write token on a node. Installer and update integration require separate review, rollback design and end-to-end tests.


## Product source identity separation

- PRODUCT_REPO is the private product source used by installer and portal for product-owned portal/controller files.
- awgctl.sh retains AWG_REPO as its independent upstream AmneziaWG binary-release source for backward-compatible operator overrides. It is not the product source.
- Hysteria, Xray, sing-box, GOST, WARP and wireproxy binaries retain their respective upstream release sources and checksum policies. A product release must never silently redirect these dependency downloads to the private product repository.


## 上游网络隔离审计补充

- GOST 的域名 bypass 规则不能单独作为 DNS rebinding 防线。GOST 服务改为显式使用固定公共 DNS IP，并由 systemd cgroup `IPAddressDeny` 覆盖 loopback、RFC1918、CGNAT、link-local 与 IPv6 私有/链路本地网段；不通过放行 metadata IP 来恢复 DNS。
- GOST 的 DNS 查询仍计入物理 TX 账本，不声明为免费流量。此项避免屏蔽 GCE metadata DNS 后导致 GOST 无法解析外部域名；仍需在隔离 GCE Linux 主机上验证实际 GOST 版本解析行为与 systemd cgroup 过滤效果。

## Offline release catalog (not a live updater)

- `release_catalog.py` stores complete authenticated packages under their signed manifest SHA-256, uses an owner-only locked catalog and atomically replaces a single durable current/previous selection record. Explicit expected-current comparison prevents concurrent stale updates. Rollback re-verifies both packages; corrupted or missing selection fails closed. It never executes a package, alters installed files, restarts services, or rolls back user/accounting data. A crash before first selection can leave an orphan requiring manual inspection. Trusted parent directories and independently pinned keys remain required. Live updater and migration are still release blockers.

## Quiesced signed portal-code update transaction

`release_update.py` adds an isolated API for the six portal source files and fixed GCP module set. It verifies both complete signed artifacts, checks installed code against the signed previous package, locks the existing core and portal update locks, writes a durable recovery journal and preserves file modes. The signed previous artifact is the code backup; both artifacts must be retained. Failed offline validation restores previous code, interruption requires explicit signed recovery, and unexpected code is never silently overwritten. It accepts the immediately preceding development artifact without this module. Business data, quota state, credentials, systemd units, core binaries and dependency controllers are outside the write set. Caller must independently prevent all service starts and stop readers/writers; callbacks are not a substitute for real systemd maintenance orchestration. No production CLI or live upgrade support is asserted. Before live use, integrate boot-time recovery gating, service stop/start and health checks, complete migration/rollback design, and test on a disposable Linux host.

## Persistent systemd maintenance gate (experimental)

The independent staged `release_update` CLI adds explicit `enter`, `apply`, `recover`, and `leave` commands restricted to an acknowledged disposable host. Persistent systemd drop-ins deny startup while either the maintenance marker or recovery journal exists, with extra dangling-symlink checks. The adapter refuses unknown/custom units and overrides, snapshots previously active units, stops owned proxy services before the portal, and checks loaded gates and stopped states. Offline validation parses and imports the portal in an isolated Python process. Leave verifies the selected signed source, requires no journal, and removes only the maintenance marker; it never starts services or changes enablement, avoiding silent revival of quota-suspended services. Operator must retain artifacts and the independently trusted updater. This is not a real-host validation; automatic post-start health/rollback and policy-aware resumption are still open. Direct privileged service/binary modifications outside the maintenance protocol remain out of scope.

## Two-stage portal resumption and proxy hold

A durable proxy hold precedes removal of the maintenance marker. Proxy-only ExecStartPre checks fail service start while the hold exists, including dangling symlinks. Existing development gates upgrade on entry. `resume-portal` starts only a previously active portal and probes its literal loopback HTTP health endpoint, without redirects or credentials. Failure stops the portal and retains the hold; re-entering maintenance retains the original active snapshot. `release-proxies` explicitly removes the hold only after signed code, health, and disabled/unsuspended quota checks; it never starts proxies. Enabled quota or ambiguous state remains a release blocker. Full policy-aware restart and automatic runtime rollback still require real-host validation.

## Local node data snapshot and recovery staging

The experimental signed maintenance CLI can create a bounded owner-only local data snapshot of explicitly enumerated files while managed services are quiesced. The installed signed code and pre/post source bytes are checked, required fields and GCP config/ledger presence are validated, and the snapshot records SHA-256, size and original mode. The manifest digest must be retained independently. Verification rejects unexpected files, links, permission failures and tampering. Recovery staging writes only a new private directory and retains original accounting bytes; no live restore, cross-instance baseline or migration is performed. These snapshots contain plaintext secrets and exclude external certificates, AWG/WARP state, systemd/firewall, binaries and external credentials. A complete encrypted portable migration and actual service validation remain blockers.

## Authenticated encrypted partial snapshots

The isolated maintenance CLI now supports encrypt-data and decrypt-data using OpenSSL CMS AuthEnvelopedData, AES-256-GCM and RSA-OAEP with SHA-256/MGF1-SHA256. A separately pinned recipient certificate, ciphertext digest and manifest digest bind the selected backup. Public-key encryption does not authenticate the sender. Linux anonymous memory files pass certificate/key bytes to OpenSSL; no secret is placed in argv, environment or logs. The unencrypted PEM private key must be owner-only (0600), stored separately. Decryption validates the authenticated payload and exact manifest file lengths/digests before creating a new private staging tree, never overwriting live data. Source plaintext and recovery plaintext remain sensitive. This is a partial data export, not a full host migration or production restore. Actual systemd/GCP acceptance is still outstanding.

Offline verification, encryption, decryption and staging deliberately require no installed node, root, systemd or release signing key. Node-side snapshot creation remains a signed maintenance operation. Offline CLI output paths under the live node are refused.

## Supervised fresh signed installation

The explicit fresh-install path reauthenticates every staged payload file and rejects unexpected files immediately before execution, checks the live systemd manager and known unit collisions across vendor/runtime paths, and supervises the compatible installer. A durable private receipt records installation start, shell exit status and postflight state. Postflight verifies authenticated managed code, required private data, offline portal import, owned portal/core service state and loopback HTTP health. No protocol handshake or billing validation is claimed. Failure retains the partial host and receipt; automatic whole-host rollback is not implemented. Real-host installation and third-party dependency provenance remain release blockers.

## Real-system behavior CI evidence (pending execution)

Focused tests include actual local HTTP transport (strict JSON, no redirect, bounded body). The hosted CI workflow additionally installs only a UUID-named temporary runtime systemd unit running sleep, substitutes the fixture directory into the actual generated gate text, verifies start/maintenance/journal/proxy-hold and dangling-link behavior, verifies portal/proxy separation, and removes the temporary unit. It is not a real Hysteria installation, does not run production code as a service or modify /etc/hysteria, and does not certify a live upgrade, core handshake, metadata isolation or GCP accounting. The CI result must be checked before marking these checks passed.


## Account-wide offline SKU reconciliation (experimental)

The existing three-column parser remains compatible. A separate offline CLI
accepts a normalized CSV grouped by billing account, project ID (empty for
account-level rows), SKU and pricing unit. The operator must include all
relevant account network byte usage across projects and regions, including
historical/deleted projects, and preserve positive and negative quantities
separately. Do not filter to known SKUs alone or net corrections before
export. Non-network rows must be excluded by a reviewed query/source; any
unreviewed included SKU blocks the estimate. No SKU is inferred from its
description, price, credits or destination.

CSV header:

    billing_account_id,project_id,sku_id,pricing_unit,positive_usage,negative_usage

Policy JSON (schema 1, exact fields): account, month, standard_skus,
google_service_skus. The month is YYYY-MM in America/Los_Angeles usage time,
not invoice month; SKU lists contain explicitly reviewed IDs, no production
default list. The policy must be obtained and reviewed independently.

Metadata JSON (schema 1, exact fields): account, month, scope (either
all_projects_all_regions or partial), complete (boolean operator assertion),
coverage_start, coverage_end, generated_at, export_watermark (UTC Unix
seconds), csv_sha256, policy_sha256 (lowercase SHA-256). coverage_end is the
operator-declared exclusive end of the usage window, not proof of completeness;
export_watermark reflects the available export's last update, not a guarantee
that every usage record has arrived. The caller provides the expected account
and usage month independently. Both file digests bind the snapshot metadata
but do not establish authenticity.

    python3 -m gcp_node.reconcile --csv account-usage.csv \
      --metadata metadata.json --policy reviewed-skus.json \
      --account AAAAAA-BBBBBB-CCCCCC --month 2026-11

Amounts are exact rational bytes, rounded up for Standard totals and down for
Google-service informational totals. Projects are rounded separately for
display; the account total is rounded only once. The conservative estimate
uses 200 GiB across all projects and regions (pricing table account basis);
the overview has a more granular regional/SKU description, so the model
does not assume extra free allowances. Remaining is null when scope is
partial, the month is historical, data/watermark is older than 24 hours,
negative adjustments or unknown SKUs exist, or no Standard row is present.
Even a fresh complete report may omit delayed usage. No report is a Google
authenticated statement; authoritative remaining stays null and there is no
automatic quota release, subtraction, or baseline reset. This is read-only
manual reconciliation; no billing export is enabled or queried, and no paid
resource is created. The portal continues to use local-only guard semantics. An explicit local CLI
publication (--publish-directory) atomically replaces an owner-only report
file; the authenticated management status includes a separate sanitized
summary revalidated on every read, including current freshness. Account and
project IDs are never included in the portal summary. Invalid/missing reports
have no effect on the local guard, and legacy billing fields stay null. There
is no web upload, external query, or automatic quota release.

Official references:
- https://cloud.google.com/vpc/network-pricing
- https://cloud.google.com/network-tiers/pricing
- https://cloud.google.com/network-tiers/docs/overview
- https://docs.cloud.google.com/billing/docs/how-to/export-data-bigquery-tables/standard-usage

## GCP policy serialization and guarded hold release

A cooperative owner-only policy lock serializes portal mutations, worker polling and the new maintenance release path (policy before ledger lock). Worker contention retries on the next tick; long policy operations may delay sampling and still require operational timing validation. Disable checks current counters rather than only cached usage. `release-gcp-proxies` is explicitly limited to a healthy held portal with enabled GCP protection, disabled local quota and no persisted suspension. It rechecks instance identity and Standard Tier, advances the existing ledger without resetting, installs a separate owned persistent systemd pre-start guard for each managed proxy, reloads and verifies the gates and rechecks prospective TX before removing the hold. Pre-start checks use local boot/interface continuity, current counters and cached tier freshness; they do not call metadata from a proxy context. No proxy is started by the release operation. A selected old bundle without the guard is refused; a rollback to older code with the persistent guard installed fails closed at startup. Real GCP/actual proxy validation, full automatic service recovery, simultaneous local quota/controller policy handling and old-version gate migration remain outstanding. The offline account report is now included in partial node snapshots.

## Rollback startup gate compatibility

While all owned services are stopped and the persistent maintenance marker is retained, leave migrates only byte-exact owned obsolete startup drop-ins. A selected signed runtime without the guard, or a guard with a missing configuration, may remove those drop-ins only when no local or GCP quota is enabled, no suspension is present, and no surviving ledger lacks its configuration. An enabled/ambiguous policy blocks leave; the ledger is never reset or deleted. Interrupted migration retains maintenance; enter reloads and rechecks before retry. Startup checks also require a durable collector sample no older than 30 seconds. Hosted CI extends the actual temporary systemd smoke with the generated Python startup command using a private fixture path and an unprivileged account, real sysfs counters and synthetic config; tests cover allowed, over-limit, missing config. No external metadata request or production service is performed. This does not complete automatic recovery, cross-host migration or full protocol validation.

## Restricted configuration recovery transaction

The signed maintenance CLI adds restore-config, recover-config and commit-config. Both snapshots must originate independently from the node, match the selected signed release and have identical fixed file sets and permissions. The before snapshot must byte-match the entire current partial snapshot (CAS). The only permitted differences are config.yaml and the local TLS pair; portal, credentials, per-user usage, GCP config/ledger, offline account report and all auxiliary protocol data are protected by exact equality. The existing signed-update journal carries a distinct recovery type, so boot gates and leave refuse unfinished recovery. Ordinary failures roll back to the before snapshot; interrupted transactions require explicit recover-config with the same two independently authenticated snapshot digests. Unknown current bytes are refused instead of overwritten. A successful write retains the journal, blocking leave and managed service starts until explicit recover-config or commit-config --confirm-host-review. Commit verifies exact candidate bytes and quiescence but merely records an operator acknowledgement of independent host review; it is not a tool-run configuration or protocol validation. Maintenance remains in place after commit; no service is started. This does not implement cross-host activation or complete host backup. Real configuration/TLS/protocol acceptance remains a separate requirement.

## Restricted customer migration destination transaction

The candidate preparation now returns migration_at, used to reproduce the exact candidate from independently pinned source and destination snapshots. The destination operation verifies the selected signed installed code, all three snapshot digests and the reproduced candidate; only portal.json may change, its mode must remain 0600, and the before snapshot must byte-match the current local data. Only the core and portal owned units may exist. Apply and commit require an explicit source isolation acknowledgement, commit also requires target review. These are operator attestations, not evidence of remote shutdown. A distinct persistent journal blocks service starts and leave; recover with the same inputs restores the destination before-image, never overwrites unrecognized live state, and does not require an isolation acknowledgement. Commit requires exact candidate bytes and quiescence, and leaves maintenance in place. No service starts or GCP ledger modifications occur. The remaining blockers are source-side exclusivity/final accounting evidence, GCP cross-instance accounting, auxiliary protocols and real migration activation. The existing configuration restore API still rejects user modifications.

## Hosted end-to-end signed node lifecycle acceptance

A separate Ubuntu 24.04 GitHub-hosted job builds two actual immutable Git revisions (pinned earlier development release and current checkout), signs them with an ephemeral test key, executes the real supervised installer, then exercises real systemd maintenance, signed update, portal health, explicit hold release and rollback. The actual local Hysteria client uses the generated authentication/obfuscation values and pins the generated leaf certificate. The /online endpoint must observe the authenticated connection. Negative authentication and an isolated synthetic loopback target verify denial. Credentials/config are checked after update and rollback. The runner is temporary, with an independent early inbound TCP/UDP fence before install, no production secrets or GCP API calls, and only local protocol traffic; ordinary core/package downloads remain necessary. Raw installer/client logs remain private and are not uploaded. This is an acceptance workflow, not evidence of a successful run until actual CI reports success. It does not exercise all protocols or real GCP billing.

The owned certificate self-heal oneshot service now has its own persistent maintenance gate and is checked for quiescence alongside the portal and proxies. Existing timer/path enablement is preserved; neither trigger can execute the helper while the maintenance marker exists. Foreign service content or overrides refuse maintenance. The fresh-install collision list includes the certificate self-heal path unit. This does not establish isolation from arbitrary privileged host processes.

## Hosted encrypted partial backup and configuration recovery acceptance

The hosted lifecycle now additionally exercises the real installed node after signed upgrade: quiesced partial snapshot, ephemeral RSA recipient, authenticated encryption/decryption, byte-exact staging and original permissions, a deliberately invalid disposable configuration fixture, persistent-journal restore/recover/reapply/commit, and actual service resumption with the exact known-good configuration and unchanged credentials. The intentionally damaged configuration is never started. No backup, key, secret logs or credentials are uploaded. This extends the real-host acceptance only when CI actually passes; it is not full-host backup, arbitrary TLS recovery, cross-node migration or live GCP validation.

## Hosted restricted customer migration acceptance

The isolated hosted lifecycle adds a real destination transaction using a private synthetic offline source snapshot (no running source). It checks source isolation acknowledgement, exact destination rollback, persistent journal gating, reapply/commit, preservation of the destination identity and imported historical usage, actual local QUIC customer authentication, and rejection of a migrated exhausted account. No remote source shutdown or final source usage is proven; no GCP ledger transfer, multi-protocol migration or real two-host cutover is claimed. All fixtures and credentials are ephemeral, and the new checks require a successful hosted CI run before acceptance.

## GCP retained-state fail-closed handling

A surviving GCP state directory without its configuration is no longer interpreted as an unused feature. The portal worker trips protection, status fails rather than showing a disabled policy, all mutation actions refuse implicit reconstruction, and signed proxy release retains its hold. Enable refuses to create a zero ledger if the prior configuration was enabled or a state directory already exists. An explicit reviewed restore/reset is required; an interrupted first initialization may also need manual recovery. Enable polls and persists the latest counters before deciding whether to lift suspension, rather than relying on a cached status. These changes do not establish actual GCP billing or protection against arbitrary privileged deletion of all evidence.

## Fail-closed GCP stop persistence and hosted fault acceptance

If persisting a GCP suspension fails, a successful stop is never compensated by restarting that proxy. The in-memory suspension record retains the original active unit list, marks the write pending and retries persistence on subsequent trip checks, including directory-fsync failures. The hosted lifecycle additionally tests an orphaned GCP state directory against real installed current signed code after rollback and re-upgrade: the portal must stop the actual core, remain healthy, retain the reason across a portal restart, and never reconstruct missing configuration. The runner ends with the fault in place, without real GCP API calls. This is not proof of full VM reboot protection or real cloud accounting. Actual hosted success must be verified separately.

The hosted fault acceptance re-upgrade now identifies each phase separately. The installed core uses StartLimitBurst=5 / StartLimitIntervalSec=300; the preceding five planned starts can consume that budget before the additional fault fixture. Only after authenticated hold release and verified stopped state, CI explicitly resets the owned core's start counter once, then requires a new real client handshake before fault injection. No product rate-limit setting is changed, no failed start is retried, and no negative gate assertion is removed. A previous run failed at the pre-fault systemctl start; the rate-limit explanation is supported by the configured limit and start sequence, but was not directly confirmed by its sanitized log.

## Default-egress coverage protection

The GCP runtime now requires the configured interface set to match the usable visible IPv4/IPv6 default routes before and after each protected sample, including initialization, polling, explicit reset and startup verification. Route read/parse errors, missing defaults or route-set changes refuse startup or latch uncertainty through the existing collector. The authenticated portal exposes the same route set and refuses partial selections. Kernel reject routes are ignored, but a usable tunnel default is not silently excluded. This remains a conservative local default-route check, not a proof of all policy-routed traffic or cloud billing scope. A changed topology requires explicit review; no automatic ledger reset occurs. CI's real systemd fixture selects the actual default-route set rather than an arbitrary interface.

## Fresh installer core startup protection

The current installer now places a conditional GCP pre-start check directly in the owned Hysteria core systemd unit, before the core executable. With neither policy nor retained state, the previously unconfigured non-GCP node remains usable; with either present, the installed runtime must validate evidence or the start fails. This covers new installations and installer-managed reconfiguration of the core, not historical units that have never been regenerated, auxiliary protocols, or direct privileged binary execution. The existing signed lifecycle remains intact; a second independent hosted matrix job installs the current signed source from scratch, proves a real connection without GCP configuration, then confirms the loaded real core gate rejects an orphaned state on a subsequent start while the portal remains healthy. No cloud calls, actual VM reboot or production deployment are involved. Hosted results are required before acceptance.

## Historical signed node startup gate migration

Signed maintenance now provisions an optional evidence guard on every currently installed, recognized proxy unit before removing the maintenance marker. Nodes with no policy and no state remain compatible. Any retained evidence invokes the strict check. Existing strict guards are recognized, and a rollback to a strict-only release converts the optional guard to the strict variant when a valid policy exists; removal for older code requires safe disabled/no-evidence policy. Foreign drop-ins are refused. The migration does not start services, alter unit enablement, or reset accounting. Tests cover the optional guard, owned-unit migration and rollback, and a real historical core start refusal after a signed upgrade. This does not yet cover auxiliary protocols installed after maintenance or actual cloud/VM reboot verification.
 A missing loaded guard on a capable held release also blocks portal resumption or proxy release until maintenance is repeated; a regression test exercises that recovery.

## New auxiliary service startup guard

The core, GOST (shell and portal), Xray, AnyTLS, TUIC and AmneziaWG unit generators now use the same self-contained pre-start command. It first refuses a retained signed maintenance/update/proxy-hold marker, including dangling links, then invokes the installed strict GCP runtime whenever configuration or state exists. With no markers and no GCP evidence, it does not import the runtime, preserving compatibility with non-GCP and older installations. Existing protocol listeners, credentials, ACLs and forwarding rules are not changed. The exact command is checked across the six service templates, and a real systemd smoke exercises that command against a temporary non-network test unit using only substituted fixture paths. This is startup-gate acceptance, not proof of real Xray/GOST/AnyTLS/TUIC/AWG traffic or a full VM reboot. No production service or GCP resource is touched.

## Boot continuity and evidence freshness

Read-only status now checks durable sample age (30 seconds), tier evidence age (six hours), current Linux boot identity and configured interface identity. Historical usage is preserved for diagnosis; uncertain state no longer advertises available headroom. The portal distinguishes a recorded suspension reason from an unsafe or exhausted ledger, rather than claiming verified service termination from a quota flag alone. Startup reapplication now reports a nonzero systemctl stop status as failure. Unit tests simulate counter discontinuity after reboot and confirm uncertainty remains latched with historical usage preserved. The real systemd smoke uses a synthetic previous-boot ledger with actual current host counters, verifies pre-start refusal without rewriting the ledger, then verifies the collector persists the uncertainty and another start is refused. This is not an actual VM reboot or a measurement of shutdown-tail traffic; a real VM reboot and cloud billing validation remain outstanding.

## GOST real service acceptance and listener ownership

GOST's ExecStartPost previously attempted a loopback TCP connection even though the unit's IPAddressDeny filters loopback traffic for its processes. The shell and portal copies now inspect the actual kernel TCP listener table, require the GOST executable and the same service cgroup, and refuse a missing or foreign listener. The existing authenticated menu install is also exposed as a no-argument gost-install command. A third disposable hosted lifecycle job exercises the signed current installer, real GOST installation and the HTTP CONNECT protocol against only local test listeners on an RFC 5737 address assigned to loopback: positive credential/data transfer, missing and incorrect credential denial, and protected loopback destination rejection. The existing host ingress fence remains in effect. This tests the installed unit and a fixture configuration, not the web configuration endpoint, other GOST protocols, DNS rebinding, or the remaining protocols. Results must be confirmed from hosted CI before claiming acceptance.

## GOST multi-transport regression completion

The first real HTTP CONNECT hosted test passed, including credential rejection and protected destination denial. The full Python suite exposed an obsolete socket mock and an undocumented CLI command. The mock is migrated to actual listener-probe errors, retaining malformed-config and monotonic-time checks; README documents the command. The same isolated lifecycle now also exercises TLS-pinned HTTPS CONNECT and SOCKS5 user/password negotiation, actual transfer and local destination denial. All protocol traffic targets local fixture listeners only, with the independent ingress fence retained. New transport results remain pending hosted CI; web configuration endpoints and DNS behavior are not covered.

## Xray isolated real-core acceptance

All three GOST transports passed the real hosted test, and the full regression suite was restored. A separate hosted matrix job now uses the current signed node install, the product's official-checksum Xray installer, owned unit generator, private-network routing builder and configuration transaction. A loopback-only VMess TCP fixture checks real bidirectional data transfer, rejection of an unlisted UUID, denial of literal loopback and localhost destinations, and rejection of an invalid configuration candidate without replacing the running configuration. The client and target are local, the RFC 5737 destination is assigned only to loopback, and the outer ingress fence remains. It does not verify the Web configuration endpoint, VMess WebSocket/TLS, Reality, VLESS Encryption, arbitrary DNS rebinding, or other protocols. Hosted CI results are required before acceptance. No cloud instances or production deployments are created.

## VMess WebSocket and verified TLS acceptance

The preceding hosted Xray TCP acceptance and all five workflows passed. The same isolated Xray job now additionally transitions the working configuration to the product's VMess WebSocket/TLS transport shape through its existing configuration transaction. A disposable CA and SAN-bearing leaf are used without changing host trust or disabling certificate verification. The test verifies bidirectional traffic, unknown UUID rejection, untrusted CA, wrong hostname, incorrect WebSocket path, and protected literal/domain destination rejection, followed by invalid-candidate preservation. The TCP test remains intact. The fixture does not claim Web endpoint/certificate provisioning acceptance or cover Reality/VLESS Encryption. Hosted results are pending.

## VLESS Encryption/TLS real-core acceptance

Hosted VMess TCP and WebSocket/TLS acceptance passed, including certificate, hostname and path rejection. The isolated Xray lifecycle now also uses the product's real VLESS Encryption key-pair generator and eligible-client builder, switches the existing test listener through the product configuration transaction, and exercises real bidirectional transfer with verified local TLS. It requires denial of an unrelated valid encryption key, an unlisted UUID, untrusted CA, wrong hostname and protected literal/domain destinations. Prior VMess tests and invalid-candidate protection remain. This uses disposable fixture keys and local test listeners only; it does not exercise the public certificate provisioning flow, Reality, production nodes or the web management endpoint. New results remain pending hosted CI.

## Reality isolated protocol acceptance

Hosted VLESS Encryption/TLS acceptance passed, including unrelated key rejection and real transfer. The existing real Xray matrix now also exercises Reality with the product's eligible-client builder, Xray's ephemeral X25519 test key generation and a local TLS 1.3 fixture (no third-party destination). It checks the actual protocol's authenticated transfer, unlisted UUID denial, unrelated key and short ID rejection, protected destination rejection, and final invalid-candidate protection. The fixture does not test remote TLS destination compatibility or public network deployment, and no external camouflage target is contacted. The disposable local TLS process is terminated on exit. New results require hosted CI confirmation.

## Consolidated remaining sing-box acceptance and Reality fixture correction

The previous Reality extension did not pass: hosted logs show all preceding Xray transports passed, followed by a timeout. The prior OpenSSL fixture negotiated h2 without implementing HTTP/2. This revision replaces it with a loopback-only Go standard-library HTTPS server (actual HTTP/2 support, TLS 1.3, no module/toolchain download), adds explicit fixture and configuration checkpoints and a sanitized authenticated-target timeout message. This is a revised test hypothesis, not proof of the cause or a verified fix. A separate parallel hosted job now tests both AnyTLS and TUIC with the real checksum-verified sing-box installer, exact unit templates, product config/user builders and config transactions. It exercises trusted TLS, bidirectional data, wrong password, untrusted CA, loopback/localhost denial, invalid candidate preservation and customer revocation while retaining master access and the other service. The fixture does not mutate live portal customer data. No public protocol traffic or cloud resources are used. All new results are pending hosted execution; no test is suppressed or marked optional.

## Verified Xray completion and remaining release gates

The Reality fixture correction passed the real hosted Xray matrix, including all earlier transports. The sing-box matrix failed before any service started because the synthetic customer used expires_at=0; the shared authorization predicate deliberately treats zero as expired and only null/missing as unlimited. The fixture now uses null and checks eligibility directly, without changing product authorization. The fresh-current job also exercises real loopback HTTP login, secure cookie attributes, anonymous and incorrect credential rejection, authenticated quota/proxy reads, invalid mutation rejection, and logout session invalidation. This is an HTTP API acceptance, not a browser visual or all management-function test. README now distinguishes actual isolated signed install/upgrade/rollback results from outstanding release gates. Remaining: sing-box acceptance confirmation, AWG real transport, full Web mutation/browser coverage, real source/destination cutover, real reboot, actual billing reconciliation, production release key and artifact review. No production action or cloud resource creation is authorized by these tests.

## Verified development acceptance and CI supply-chain hardening

GitHub Actions on immutable commit `1ae140b62f83023424a19f484846d596de87ce1a` completed successfully: [Tests (push)](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47386308173), [Tests (PR)](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47386322782), [GCP foundation (push)](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47386308231), [GCP foundation (PR)](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47386322885), and [isolated signed lifecycle](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47386308322). All five lifecycle matrix jobs succeeded: lifecycle, fresh-current, GOST, Xray and sing-box. This closes the prior pending hosted sing-box and portal HTTP authentication checks on that tested commit; it is not browser, real GCP, real AWG transport, or production acceptance.

The workflows now pin the existing GitHub Action major-version references to their resolved immutable commits and disable checkout credential persistence. The AWG manual workflow defaults to build only (publishing requires `publish=true` or an explicit `awg-v*` tag); no release workflow is dispatched by this change. The lifecycle path filter includes AWG controller and test fixture changes. The hardening commit needs its own CI result; this record does not claim that result in advance. AWG upstream source tags, runner images, apt and third-party core downloads are not fully reproducible or independently authenticated by pinning Actions alone. Cross-architecture AWG artifacts and actual tunnel transport remain unverified, as do full browser management, real reboot and two-node migration, live GCP accounting, independent production signing and artifact delivery. Keep the PR draft and do not deploy.

## CI regression correction after supply-chain hardening

Commit `36c35041b9066822b62437adfa62e7e370af877a` passed both GCP foundation workflows and four of five real lifecycle jobs. Both full regression runs failed a single old literal checkout-tag assertion (2,891 tests, one failure, two skips). The replacement checks actual action references for full immutable SHAs, the reviewed Node 24 checkout commit, disabled credential persistence and manual AWG publish default, preserving the token/smoke checks. The lifecycle job passed installation, upgrade, encrypted backup/configuration recovery and restricted customer migration, then failed with a generic systemctl exit at rollback. Start-rate exhaustion is a plausible but unconfirmed hypothesis. The test now resets only the two known active, healthy owned units' planned start budgets before each signed lifecycle transition, with no pending marker or job; it does not reset a failed start, change product rate limits or retry a failed operation. Held start must demonstrate an actual failed systemd assertion rather than start-limit denial. Failure logging identifies the precise phase and fixed non-secret systemd state fields. No runtime source changes, production actions or cloud resources. New CI results are required.

## Verified regression recovery and unsigned operator handoff

The final correction commit `02f72b9f752bacf9f3f062cc63d98942bc00af7f` passed [Tests push](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47404189657), [Tests PR](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47404195480), [foundation push](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47404189991), [foundation PR](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47404195479), and [all five hosted lifecycle jobs](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47404190025). The earlier rollback failure did not recur; the original rate-limit cause remains a hypothesis rather than a directly observed diagnosis.

The unsigned development handoff now builds from the exact push commit after successful foundation tests and independently repeats the deterministic build via the new `release_build --review-dir` mode. A private Actions artifact contains exactly the unsigned pair, expires after seven days, and is not a production release. Offline operator review must run from a separately trusted and reviewed checkout, with a fixed independently approved commit and version; comparison does not authorize signing or deployment. Negative tests cover wrong commit/version, both mutated files, extra/missing entries and symlinks. The new implementation requires its own CI verification; no production signing key, cloud resource or node access is used. Full browser acceptance, AWG/WARP real traffic, cross-platform, real reboot/two-host cutover, GCP reconciliation and production release approval remain open.

## Verified unsigned handoff and expanded hosted customer management acceptance

Commit `8c2c5fd993429b28f42c12857192ec345cc79f6a` passed all five push/PR workflows and all five hosted lifecycle jobs. The [foundation push run](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47412654552) produced private unsigned candidate artifact 15881783680 (2,412,651 bytes), with repeat-build review and upload successful. This is an unsigned development artifact, not a production release or an operator signature.

The current signed-node HTTP acceptance now exercises a disposable customer through the actual web form and authenticated REST API: anonymous/invalid creation denial, create, duplicate conflict, persisted limits, disable, renew while disabled, enable, delete, repeated delete, master-account deletion refusal and authentication before/after state changes. Uses only local HTTP and generated fixture credentials on the existing isolated hosted runner. No direct portal database mutation or production access. Existing negative and positive authentication checks remain intact. This is not browser UI, active connection revocation across all protocols, actual GCP or production acceptance. The new checks require successful hosted CI before being marked passed.

## Verified customer management and stronger local QUIC acceptance

Commit `f64b34c42ab67033ad22807beeb612bc7d43466d` passed both general test and both foundation workflows. The fresh-current hosted job passed the new real customer management lifecycle, including create/conflict/delete, disable/renew/enable, persisted state and master authentication. GOST, Xray and sing-box jobs also passed. The historical lifecycle job failed at the first installed client's online stats observation, while both owned systemd units reported active/running/success; no upgrade or rollback ran in that job. Root cause remains unconfirmed. See [hosted acceptance](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47420316592).

The real Hysteria client test now requires bidirectional synthetic payload transfer through the actual client and core to an RFC 5737 fixture assigned to loopback, checks the local route and holds the authenticated stream open during the existing positive online-stats assertion. The temporary address is removed after the fixture closes; the ingress fence, certificate pin, negative auth and loopback destination denial remain intact. Fixed boolean diagnostics distinguish local listener readiness, positive transfer, stats response and matching user; raw credentials and client logs remain private. No retry of a failed transfer, product ACL changes, production service changes or external traffic target. Hosted verification is required; the original timeout's cause is not proven.

## Verified QUIC lifecycle and sing-box metadata availability hardening

Commit `750c4ab3cb447782dbb0e0f90f3505fc93bd3421` passed both general and both foundation workflows. Hosted lifecycle, fresh-current, GOST and Xray passed; sing-box passed initial signed installation and bidirectional QUIC but failed before its AnyTLS/TUIC protocol checks at official binary installation. The old test discarded the installer error, so the exact original cause is not proven. See [hosted workflow](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47422690034).

The sing-box installation path keeps the official live metadata as its first choice and fails closed on malformed metadata, missing digest, invalid tag, TLS verification failure, unexpected HTTP statuses, hash mismatch and unsafe archive content. For explicitly listed temporary HTTP failures or network unavailability only, it may use the reviewed stable release v1.14.7 and three architecture-specific SHA-256 values obtained from the official latest and exact-tag GitHub APIs on 2026-12-05. This does not replace digest checks, extract unsigned/unverified content, or overwrite a sufficient existing version. A fallback binary must match the pinned version exactly. New regression tests cover accepted checksum-verified fallback, corruption, wrong version, invalid metadata, missing digest, HTTP 404 and TLS failure. The pin is a maintenance responsibility; update it through reviewed commits, and do not interpret its presence as a security audit of the upstream release. Hosted failure reporting now exposes only sanitized categories. No production resources or deployment. New tests and real protocol acceptance remain pending.

## Verified live matrix and browser acceptance expansion

Commit `669975155ecdc48e9e414e7fd3b6c0f8380d0ce3` passed both foundation workflows and all five hosted lifecycle jobs. The [sing-box job](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47425333458) used the normal official metadata path (pinned fallback=False) and passed real AnyTLS/TUIC transfers, TLS rejection, protected destinations, invalid config and revoked-user/master checks. Both general workflows failed one regression of 2,896 tests (two skipped): the oversized metadata diagnostic lost its original size-specific message. This change restores the fixed size diagnostic and separately handles invalid JSON without echoing raw remote response content; the availability fallback remains unavailable on either validation failure. Prior failure's actual cause remains unproven.

The fresh-current job now includes real Chrome/ChromeDriver via the Ubuntu hosted image's existing binaries, no additional Python or npm dependency. It exercises actual login, desktop tab activation, customer creation with disk verification, async link/QR modal, 390px narrow viewport, cancellation/default focus, confirmed deletion, logout and browser JavaScript/security console checks. Browser/driver run unprivileged, target only the loopback portal with a blocked external HTTP proxy, and retain the existing ingress fence. No screenshot or browser log containing generated secrets is uploaded. This is initial browser smoke, not all UI features, mobile hardware testing, or visual design signoff. The new revision has not yet passed CI. No production changes.

## Verified initial browser acceptance and independent AWG build candidates

Commit `53c37792d298d5aca88574c2c760f1af89ab827e` passed all five workflows, including [real Chrome management acceptance](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47472059652) on the fresh-current signed node. The browser log confirms desktop login/create/connect modal, narrow viewport, delete cancel/confirm, logout and console. It does not close every UI feature or visual review.

AWG build-only mode now produces six unsigned install-shaped archives and a checksum list without publishing. Reviewed upstream refs: amneziawg-go v0.2.19 = 1cc94272ca8e9e223a5fe76382f5880f09d3c12d; v3.1.20260828 = b5928efb6ca19f0153958460c3d141f04abc5c2e; tools v3.1.20260812 = ee0f0a9aa34ff0a0da4b3433b9512781cfe02843 (official tag API checked 2026-12-05). Unsupported tag overrides fail until reviewed pins are updated. Native executable checks, static-link and ELF architecture checks, exact archive member set, source revision records and SHA256 checks are mandatory. Manual publishing stays opt-in on main; development pushes to the build workflow cannot publish. Existing explicit release tag path is preserved, not invoked. The historical AWG smoke no longer fetches the upstream installer, requires an operator-verified local stage and a disposable host with no AWG state. Its remaining upstream AWG binary dependency means it is not the independent signed-product acceptance gate. Current CI must validate the build; actual AWG tunnel, cross-architecture execution, authenticated private binary delivery, WARP, real GCP and production release remain open. No release or production node action taken.

## AWG unsigned build verified; independent offline signature boundary

Commit `f962d7345d76d40f9216e62dbc29074bf0062485` passed six workflows. The [AWG build](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47486583310) completed all nine compilation jobs and the packaging job; publication was skipped. Private unsigned artifact 15918294382 contains the six archives and checksum list (11,048,220 bytes, expires 2026-12-12 UTC). No architecture-specific runtime tunnel is inferred from these build checks.

The signed AWG dependency index uses a distinct object kind, exact product and immutable build commit, complete six-asset set, sizes and SHA-256 hashes, with the existing out-of-band pinned Ed25519 verifier. Build with `python3 -m gcp_node.signature awg-manifest --directory DIST --commit COMMIT`; DIST must initially contain exactly the six archives and SHA256SUMS. Review the artifacts independently before signing the manifest with the operator's offline key. The `awg-stage` subcommand takes explicit --directory, --parent, --manifest, --signature, --public-key, --key-sha256, --commit, --arch and --line inputs; the staging parent must be owner-only 0700. It verifies before staging exactly the chosen archive as 0600, no unpacking or execution, no existing file replacement or network. Use independently obtained verifier/key/pin/commit, not values trusted merely because they accompanied the download. CI signs with a disposable key and byte-compares all six actual staged archives; the uploaded candidate stays unsigned (manifest, SHA256SUMS, archives only). New validation tests cover malformed manifests, wrong product/key/commit, corruption, symlinks, private directory requirements and inconsistent checksums. This change does not connect the legacy awgctl install/update path to the new offline verifier, authenticate upstream source safety, or establish live tunnel behavior. No production key or release publication. New CI results pending.

## Verified signed AWG index and local binary acquisition integration

Commit `03c48a90313c058def69e230fa6a33a1ce0dd349` passed six workflows including the [AWG build and signed archive staging](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47494596370). All nine compiler jobs and packaging passed; release publication skipped.

The shared AWG install/update binary acquisition function now selects offline signature verification on independent product nodes (bundle-only flag, installed gcp_node/config, or local AWG trust/candidate presence), with no fallback to the legacy network source on failure. Operator must provision `/etc/hysteria/awg-trust` (0700, root-owned) containing `public.der` and `selection.json` (0600, single-link root-owned files). Selection schema is exactly {schema:1, commit: exact reviewed AWG build commit, key_sha256: independently obtained DER public key pin}. Separately copy the reviewed archives, awg-manifest.json and operator's awg-manifest.sig into `/etc/hysteria/awg-release`. Do not obtain the trusted pin or selection merely from the candidate download. The installed product verifier authenticates the selected archive before the existing tar safety checks and transactional binary replacement. Trust provisioning/rotation is still an explicit operator task. Legacy non-product hosts preserve compatibility; the signed path cannot use it. New CI exercises both native AWG versions from actual signed candidates into private fixture destinations, checks bytes, version commands and failure without any legacy download. It does not start network interfaces or services; actual full install/update transaction and live tunnel remain open, as does signed distribution/update of the controller itself via portal and terminal. No production deployment or signing. New CI results pending.

## Verified AWG binary acquisition and signed controller delivery

Commit `9bf1429d8a873d22ea41e193804b2c0e8d77c7a1` passed all six workflows. The [AWG build job](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47497257239) passed actual native signed AWG 2/3 binary acquisition into isolated fixture paths and negative checks; no live service or tunnel is inferred. Release publication was skipped.

Controller delivery on independent nodes now verifies the complete existing signed product bundle, extracts only the authenticated awgctl.sh bytes, parses Bash syntax without executing, and atomically installs the controller only after checking owner, modes, symlinks, hardlinks and exact product version/build commit. Provision `/etc/hysteria/awg-controller-trust` as root 0700 with public.der and selection.json as 0600 single-link files. Selection keys are exactly schema (1), commit, version and key_sha256. The separately delivered `/etc/hysteria/awg-controller-release` directory contains manifest.json, bundle.zip, manifest.sig. These are the ordinary signed product artifacts, not AWG binary artifacts. Independently obtain the trust pin and commit/version; do not use candidate-supplied trust. No automatic network fallback on independent nodes, even when an old controller already exists. Terminal and portal paths use the same verification helper; portal command execution rechecks it. Tests cover real signatures, idempotence, syntax failure, bad trust and tampering; foundation CI exercises actual terminal helper with real product bundle and fixture destinations. Manual operator provisioning and rotation remain required. The portal's real signed controller call and full AWG service lifecycle remain unverified in hosted acceptance; no production release or deployment. New CI results pending.

## Controller regression corrections and portal dispatch coverage

Commit `aa37915ca52e7b984b747bae7388ca8db5713596` passed the hosted signed-node lifecycle, but both general and both foundation workflows failed. The full general suite reported 2,904 tests, three failures and two skips: missing-verifier diagnostic differed from the established refusal contract, a function-local import violated portal source hygiene, and the internal HY2_DIR constant was mistaken for a user-facing environment setting. The foundation suite had one of those failures (181 tests); it did not reach the real signed terminal handoff step. See [general regression](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47499186533) and [foundation regression](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47499186524).

This correction checks installed verifier presence before invoking Python and preserves the existing network-fallback refusal wording, keeps HY2_DIR internal, and moves the optional portal controller import to module scope. The actual nested portal delivery/execution helpers now have a regression using real signed harmless fixture bytes in temporary directories: successful verification/execution, tampered bundle refusal before subprocess execution, unavailable verifier refusal, preserved previous file, and no remote fetch. The test redirects the fixed node path in its isolated namespace; it is not real HTTP or AWG service acceptance. No original assertion weakened, no deployment. New CI results pending.

## Verified controller regression and dedicated native AWG service acceptance

Commit `4692282d1dc63ecfce4d104da09210cbdfd7ba39` passed all five workflows; both general and both foundation suites passed and the [hosted lifecycle](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47500521669) passed. The signed terminal handoff and extracted portal dispatch regression now pass. They are not equivalent to a running AWG service.

The AWG workflow now has a separate disposable hosted AMD64 VM job consuming only the current run's candidates. It creates ephemeral test signatures for the actual product bundle and AWG manifest, independently provisions trust and delivers the authenticated controller, then exercises real systemd/user-space AWG 2 and 3 fresh installation, real peer creation/removal and runtime peer readback, same-line update with byte-preserved configuration, tampered archive denial and rollback, actual stop/start, and uninstall. An independent nftables fence blocks external UDP on the test port, all AWG interface ingress and forwarding; it remains on failure. No external peer, public traffic or production infrastructure, no uploaded private logs or keys. Explicit historical release publication additionally requires this job. This is native service lifecycle acceptance, NOT a connected peer, bidirectional tunnel, forwarding validation, cross-architecture execution, real portal HTTP AWG mutation, WARP, or final production release. TUN/systemd/iptables availability and real service behavior remain subject to hosted CI. New results pending.

## First native service failure, rollback correction and bounded diagnostics

Commit `4dcd8ac58b8f01d6f345c22b9621b43b0b7b3619` passed both general and both foundation workflows and the signed-node lifecycle. Nine AWG compilation jobs and packaging passed; the dedicated service job failed at the combined AWG 2 controller/fresh-install phase before subsequent checks. The [run](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47501443461) does not establish whether controller verification, installation, health, or version readback failed. Publication skipped. No original root cause inferred.

A separate code-review defect is corrected: fresh rollback attempted to remove the new configuration directory before removing binaries.VERSION. Directory removal now occurs only after tracked binaries and metadata are restored/removed, rejects a symlink, preserves unknown contents and reports incomplete rollback rather than silently ignoring failure. Added two real Bash fixture regressions for empty and nonempty directory outcomes. The hosted script splits controller/installer/health/readback phases and reports fixed diagnostic categories, numeric return status, unit states and file-presence flags before cleanup; no raw logs, keys, command traces or configuration values are emitted. The ingress/forwarding fence remains on failure, and no failing check was skipped. New CI pending; actual service failure not yet confirmed resolved.

## Native controller verification boundary and hosted destination preparation

Commit `3f76cc317835d7d8770fba1d936a14e5511bb40e` passed all five general/foundation/node lifecycle workflows, and nine AWG compile jobs plus packaging. The [native service job](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47502539092) failed specifically at AWG 2 signed controller verification, with verifier indicator, unit not-found/inactive and all AWG assets/interface absent. No native installer ran. The previous diagnostic category still covers multiple errors; the exact refusal reason is not established.

This revision checks the root-owned, non-writable executable destination and ancestors on the disposable hosted runner, records only numeric owner/mode, and secures /usr/local/bin if the hosted image has a non-root owner or group/other write bits. It does not change /usr or /usr/local, accept a symlink, or weaken the production verifier. The hosted VM is destroyed by the runner; no production directory permissions are changed. A separate private root-owned destination verifies the identical signed controller bytes before touching the real executable path. Fixed diagnostic subcategories distinguish trust, signature, destination, commit, and script errors; ERR propagation is enabled. Added regression proves group/world-writable executable destinations are refused even when the signed payload is correct and the prior controller exists. The hosted-directory adjustment addresses a plausible environment mismatch, not a proven root cause. All native service checks and fencing remain mandatory. New CI pending.

## Verified native AWG lifecycle and isolated bidirectional data-plane acceptance

Commit `20dbf691fda7d21fb13cad211c9d78a34859674c` passed all six workflows. [Native AWG service log](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47503414923) confirms the hosted executable directory was root-owned mode 0777; securing it to 0755 was followed by successful private and actual controller verification. Both AWG 2 and 3 passed real signed install, peer lifecycle, same-line update, tamper rollback, stop/start and uninstall. Publication was skipped. Product trust checks are unchanged.

The native service test now adds a separate local-only data-plane fixture after the rollback and restart checks, before peer deletion. It uses the installed native binaries and the actual controller-rendered server/client configurations (client endpoint changed only for the fixture), two new Linux network namespaces with one veth pair, no default routes, no host-side veth, no forwarding or external interfaces. It strips wg-quick hooks rather than executing them in the fixture. Both native peers must exchange independently generated 32 KiB TCP payloads with digest acknowledgements, report handshakes and show at least 32 KiB sent/received on each endpoint. Namespace cleanup is scoped to namespaces created by the invocation; the original host ingress and forwarding fence stays in place. No raw credentials, configs or peer keys in CI output. This tests native isolated data plane/config compatibility, not traffic through the already running systemd interface, Internet/NAT forwarding, WARP, non-AMD64 execution or production deployment. New CI pending.

## Verified AWG data plane and isolated generated firewall rule acceptance

Commit `e39e7f14df7c434785a76523945ff21d0495d5e4` passed all six workflows, including [native AWG lifecycle and local tunnel acceptance](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47504947438). Native AWG 2 and 3 each exchanged authenticated 32 KiB TCP payloads in both directions and passed handshake/counter checks; all lifecycle checks also passed. Publication skipped.

The local data-plane fixture is extended with a third isolated destination namespace, no default routes or external interfaces. The actual generated server PostUp/PostDown rules run only in the isolated server namespace, replacing only the interface name. The forwarding policy starts DROP. Direct server-to-fixture baselines prove all listeners reachable; then a tunneled connection to a documentation-range test destination must succeed with the expected NAT source and payload digest, while five protected CIDR classes must time out against the same controlled listener. The simulated metadata address is local to the namespace, never an actual metadata request. Exact positive FORWARD and MASQUERADE counters plus each protected DROP counter are required. PostDown must restore the original forwarding/NAT rule sets. Existing host fence remains intact; namespace cleanup removes only fixture-owned resources. This does not test public Internet, real metadata, actual production network forwarding, external clients, WARP, or non-AMD64 runtime. New CI pending.
