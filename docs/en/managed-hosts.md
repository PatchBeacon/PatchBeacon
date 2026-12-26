# Managed hosts and assessment history

[Deutsch](../de/managed-hosts.md)

Requires migration 0012 and the latest backend. Host identifiers are stable logical identities. Use a new identifier for a different machine; explicit replacement of configuration retains history.

## Register a host

Provision a dedicated non-root SSH account on the target, grant only the read access required by the package queries, and install the collector's public key in its authorized_keys. Independently verify the target's SSH host key before placing it in known_hosts. Do not use root, password authentication, agent forwarding or automatic host-key acceptance.

On the collector, store the SSH private key with mode 0600 owned by patchbeacon and a trusted known_hosts file readable by patchbeacon. Use absolute paths under /etc/patchbeacon/ssh (not /home, which the systemd unit protects). Database records contain local paths, not key bytes. Restrict write access to the host configuration database and key/policy directories to trusted administrators; these CLI operations are privileged administration, not an unrestricted API.

```bash
sudo -u patchbeacon /opt/patchbeacon/.venv/bin/python -m patchbeacon host-add \
  --host-key server-01 --host server01.example.internal --user monitor \
  --identity-file /etc/patchbeacon/ssh/server-01.key \
  --known-hosts /etc/patchbeacon/ssh/known_hosts \
  --interval-minutes 30
```

The port defaults to 22; the interval defaults to 30 minutes (5–10080 allowed). A newly registered host is due immediately. Optional flags: --port, --timeout-seconds, --cache-only, --live-policy (absolute local trust policy path), --verify-installed LIMIT (1–1000), and --upstream-release (an explicit supported Debian reference for Kali). Live verification is enabled by default, using the existing approved repository trust policies. No installed-file audit is performed unless enabled. See [repository trust](repository-trust.md).

To replace settings, repeat host-add with --replace and the complete intended configuration; unspecified optional fields return to their defaults. This does not change the enabled flag. Use the same host key only for the same logical machine.

## Run scans

All examples below are subcommands of the same installed Python CLI, using its configured database URL and service identity.

```text
host-list
scan-managed --host-key server-01
scan-managed --limit 100 --workers 4
host-disable --host-key server-01
host-enable --host-key server-01
```

A manual managed scan can intentionally scan a disabled host; only the automatic scheduler respects the enabled flag. Re-enabling marks the host due immediately. Existing ad-hoc scan-host remains available and does not participate in the managed scheduler lock.

Install and enable the new timer after migrating the database:

```bash
sudo install -m 0644 /opt/patchbeacon/deploy/systemd/patchbeacon-host-scan.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now patchbeacon-host-scan.timer
sudo systemctl list-timers patchbeacon-host-scan.timer
sudo journalctl -u patchbeacon-host-scan.service
```

The timer checks every minute. A run processes up to 100 due hosts by default, ordered by next due time, with four parallel SSH workers. In config.toml, set [scheduler] workers = 4 (1–8) and batch_size = 100 (1–10000); CLI --workers and --limit override these values. The next interval starts when a scan finishes; an unsuccessful scan retries after five minutes. A PostgreSQL session advisory lock permits one scheduled batch per database, while independent host locks prevent overlapping managed scans and registry changes for the same host. Manual managed scans of other hosts can run concurrently. Busy scheduled invocations skip; busy hosts are skipped until a later run. A process interrupted during a scan leaves a RUNNING record, which the next lock-owning scheduler marks ABANDONED and makes due again. No database transaction is held during SSH/network access. The service has no aggregate batch timeout; each managed scan runs in a supervised Linux process with a hard host deadline (600 seconds by default, configurable from 30 to 3600). Set [scheduler] host_timeout_seconds = 600, or override a host with --timeout-seconds at registration. On expiry the local process group is killed, tagged PostgreSQL worker sessions are terminated, and the scan is marked FAILED with host_timeout. Completed database transactions remain intact. Database outage, uninterruptible kernel operations or a detached remote process can delay cleanup; this is not a guarantee of remote process termination. Each worker needs its own database session plus capacity for short-lived transactions. The scheduled batch divides the configured HTTP request rate between its workers; concurrent manual scans and other services have separate limits. The worker count bounds scheduled concurrency, not total independent manual processes. Do not run ad-hoc scan-host concurrently for the same host if duplicate snapshots are undesirable.

## Historical findings

```text
host-history --host-key server-01
assessment-show --assessment-id 1
assessment-show --assessment-id 1 --status VULNERABLE
host-cve-history --host-key server-01 --cve CVE-2025-1234
assess-host --snapshot-id 1 --store
```

All managed scans automatically store assessment observations. An existing snapshot can be reassessed against current data and optionally stored with --store; it creates a new assessment, never replaces earlier results. Optional verified evidence for a particular snapshot may be supplied to assess-host with --evidence-file. Do not reuse stale proof blindly for a newer snapshot.

Migration 0010 adds managed_hosts, host_scan_runs, host_assessments and host_assessment_findings. Assessments retain exact rule data, vendor feed snapshot IDs/digests and check timestamps, CSAF revision references, installed package/version/architecture, repository evidence and status counts. Reads use a consistent PostgreSQL snapshot; history inserts and completion of a managed scan are committed together. Inventory snapshots are linked to scan attempts atomically and retained if subsequent assessment fails. Findings are indexed by CVE and status. Query pagination is supported. Assessment history is append-only through the application; database administrators retain normal database privileges. No automatic history deletion is configured.

Scan statuses: RUNNING, COMPLETED, PARTIAL, FAILED and ABANDONED. COMPLETED indicates successful processing with no detected coverage issue, not absence of vulnerabilities. PARTIAL includes missing/recently unchecked expected feeds with rules for the host release, unresolved UNKNOWN findings, repository observation issues or active binary repositories that could not be live-checked when live verification was requested. The counts are individual vendor-rule observations, not unique vulnerabilities. An unmatched package or NOT_OBSERVED CVE is not proof of remediation. Scheduled scans do not invent package provenance or product-stream evidence, so many results can remain UNKNOWN even when a candidate version is verified. Full historical distro coverage, kernel/livepatch analysis, conflicting-source reconciliation and the web interface remain separate work. See [notifications](notifications.md) for automatic milestone events and delivery.

The [REST API](rest-api.md) also supports queued scans of enabled hosts. API requests are prioritized in the due-host selection and coalesce until claimed. Host management and API scan requests preserve the historical inventory.

## Password SSH alternative

From migration 0014, select key or password authentication per host in the web interface. Password mode requires no key or known_hosts file. Independently verify the SHA256 server host-key fingerprint (for example `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the target); discovery shows an unverified observation only. A mismatch aborts before password authentication. The target must allow password authentication for a non-root account. Keyboard-interactive/MFA is not supported. Passwords are authenticated-encrypted with Fernet in PostgreSQL. Back up `/etc/patchbeacon/secrets/ssh-password.key` separately from database dumps; losing it renders stored passwords unusable. For manual installs generate a URL-safe base64 32-byte random key once, store root:patchbeacon mode 0640; never overwrite. Credentials are not returned by the API. On edits, leaving the password blank retains it only if hostname, port, username and fingerprint are unchanged. Use HTTPS for production password administration; HTTP transmits credentials unencrypted. Existing CLI key authentication remains supported.

## Live repository time budget

Managed scans distinguish SSH inventory, integrity, live repositories, CVE assessment and persistence. Optional live work runs in an isolated process for at most 120 seconds and at most half the remaining scan time minus a safety margin. Timeout or worker failure preserves the SSH/cache inventory; CVE assessment continues and reports PARTIAL with the repository failure reason. Incomplete live results are not accepted as verified. The overall host timeout is unchanged. Cache-only intentionally skips live checks. This is not yet a shared repository cache.

## Demand-driven Linux feeds

Only releases detected by the latest SSH inventory of registered hosts (including disabled hosts) are maintained in `linux_package_rules`. Hosts without an inventory do not trigger speculative imports. The next feed timer picks up newly discovered releases; a subsequent scan uses the imported rules. RPM major-release rules are retained for matching minor releases. Only required vendor archives are fetched; shared archives such as Canonical OSV still contain multiple releases. Matching rules alone are stored; full original archives are optional under the storage policy. Scope changes force a new projection even if the vendor SHA256/ETag is unchanged. Unneeded rules are pruned on the next feed run. Fedora is requested for detected release/architecture pairs by the Linux timer; unavailable upstream data remains a coverage gap. Kali/Manjaro do not trigger unrelated distribution imports solely for reference comparisons.

`python -m patchbeacon prune-linux-rules` previews hosts, needed releases and removable rules. Add `--apply` to transactionally delete only those current rules. Inventory, assessments, CSAF and original archives remain intact. For large one-time cleanups, stop services/timers, back up the database and check free disk space. An administrator may then run `VACUUM (FULL, ANALYZE) linux_package_rules;` to reclaim filesystem space; this requires additional free disk and exclusive table access. VACUUM FULL is never automatic.

## Storage policy

Full CSAF revision history remains retained. New Linux feed snapshots default to SHA256, source, timestamp and required rules rather than full archive bytes. Set `[storage] retain_linux_feed_payloads = true` to opt in for future new snapshots. Historical finding evidence remains copied, but original Linux archives cannot be reproduced locally without payload retention.

Changed Linux feeds are reconciled via temporary PostgreSQL COPY staging. Identical rows remain untouched, missing rules are deleted and only new/changed rules inserted. Feed state tracks the current snapshot while rule rows reference the snapshot of their last change. Reconciliation is atomic and still requires temporary disk space.

Storage guards stop feed imports and host scans below 5 GiB or 10% free (whichever reserve is larger). Configure `[storage]` keys `min_free_mib`, `min_free_percent`, `paths`, `max_database_mib` (0 disables the size cap). Local checks cover /, /tmp and /var/lib/postgresql if present; configure additional mount paths. Monitor remote PostgreSQL disk space separately. Guards are not hard quotas.

`python -m patchbeacon storage-report` reports database/table size, local capacity and archive payloads. `prune-storage` previews obsolete Linux archive bytes (current payloads remain). Add `--history-days 30` to include old scans; latest inventories, runs and assessments per host and assessments associated with notification events are retained. Nothing is removed without `--apply`. Stop monitoring before history cleanup; active scan records cause cleanup to abort. Old scan history and backups are not automatically deleted. Standard VACUUM enables reuse, while VACUUM FULL requires adequate space and a maintenance window.

Automatically monitored `/tmp` uses its own minimum free reserve of 128 MiB (`tmp_min_free_mib`) or the configured free percentage, whichever is larger. A small tmpfs therefore does not inherently block all scans. Persistent volumes keep their 5 GiB/10 percent reserve. If `/tmp` is explicitly listed in `paths`, the persistent reserve applies to it. `storage-report` displays the corresponding kind (persistent/temporary).

### Deduplicated finding history

Migration 0021 losslessly moves existing findings into a shared SHA256-addressed content store (`host_finding_payloads`). Identical finding bodies are reused across scans, changed bodies receive a new immutable copy. `host_assessment_findings` retains a narrow reference per finding and scan, including original feed, rule and observation context. The read view `host_assessment_finding_details` reconstructs the original JSON. History, filters, CVE timelines and notifications remain intact. This is content deduplication, not a full delta chain: reference rows and inventories continue growing. Explicit history pruning also removes unreferenced finding bodies. Migration temporarily requires additional storage for new rows, WAL and backup; VACUUM makes old pages reusable. No automatic VACUUM FULL.
