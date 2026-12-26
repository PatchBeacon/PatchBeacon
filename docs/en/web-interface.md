# PatchBeacon web interface

[Deutsch](../de/web-interface.md)

The native web frontend uses HTML, CSS and JavaScript modules without a Node build, CDN, analytics or remote assets. It is a same-origin client of the versioned REST API. English and German interface text and light/dark appearance can be switched at runtime. The interface is a development preview, not a production security certification.

## Install on Apache

Install or upgrade the backend, run Alembic to head (at least migration 0012), bootstrap the first local administrator and start the Uvicorn systemd service according to [REST API](rest-api.md). Enable the managed host timer and vendor feeds. The web server does not itself execute scans.

On the collector, publish only the frontend directory, not the repository root or configuration directories. For a fresh installation:

```bash
sudo install -d -m 0755 /var/www/patchbeacon
sudo cp -a /opt/patchbeacon/frontend/. /var/www/patchbeacon/
sudo chown -R root:root /var/www/patchbeacon
sudo find /var/www/patchbeacon -type d -exec chmod 0755 {} +
sudo find /var/www/patchbeacon -type f -exec chmod 0644 {} +
```

Include [patchbeacon-web.example.conf](../../deploy/apache/patchbeacon-web.example.conf) inside an existing HTTPS-only Apache VirtualHost. It sets the document root, reverse proxy, request size limit and security headers. Do not include the separate API proxy snippet as well. Enable mod_proxy, mod_proxy_http, mod_headers, mod_mime and TLS (mod_ssl). Use an administrator-provisioned trusted TLS certificate and restrict the virtual host to the management network. Apache module enable/reload commands vary by distribution. Example on Debian/Ubuntu:

```bash
sudo a2enmod ssl proxy proxy_http headers
sudo apache2ctl configtest
sudo systemctl reload apache2
```

The example is not a complete TLS VirtualHost: configure ServerName, certificate and private key, listener and access restrictions in the enclosing host. The UI is deployed at the root of its own HTTPS origin, not under an arbitrary URL prefix. Uvicorn remains bound to 127.0.0.1:8765. Do not serve it directly to the network. On an update, redeploy the frontend together with the backend; remove obsolete assets from the dedicated document root after checking the deployment.

## Interface

- Overview: registered, enabled, running, queued, failed, partial and never-assessed hosts; vulnerable and unknown rule observations; recent events and host status.
- Hosts: list, add, edit, enable/disable, manual scan request, interval and timeout, SSH aliases and repository-policy alias. History, assessment, package inventory and repository views are tied to stored snapshots.
- CVE findings: latest stored assessments across managed hosts, server-side host/CVE/status filtering, publisher advisories and per-host CVE timeline. Historical entries remain available in the host view. Counts are individual rule observations, not unique CVEs.
- Repositories: detected internal, external and unclassified sources (not inferred from domain hints alone), live index status, candidate artifact verification and installed-file audit results. Endpoint paths and credentials are intentionally not exposed. The administrator can view redacted default-policy summaries and generate separate internal/external TOML entries for local enrollment.
- Notifications: event and delivery history, status and attempts, host filter; administrator view of configured channel metadata and template builder for TLS SMTP or signed HTTPS webhooks.
- Users & roles: administrator-only account creation, role change, enable/disable and password reset. Audit log. All users can change their own password and sign out.

The admin/operator/viewer roles are enforced by the API, not merely by navigation visibility. Operator can queue a scan of an enabled host; viewer is read-only except own session/password. Instance-wide permissions remain in effect. Scan requests return 202 and are processed asynchronously by the existing timer/worker pool. Use Refresh to load current observations.

Host registration requires locally provisioned SSH key and known-hosts file in /etc/patchbeacon/ssh; optional host policies in /etc/patchbeacon/repository-policies. Enter only their basename, not a path. CLI-provisioned hosts whose existing files are outside these directories cannot be edited in the browser until an administrator migrates their configuration. Files are not uploaded or returned.

The repository and notification builders produce TOML snippets; they do not activate or overwrite policies. Independently validate a repository fingerprint, install its public key and merge the snippet into /etc/patchbeacon/repository-trust.toml (or host-specific policy). Review notification recipients and merge the channel into /etc/patchbeacon/notifications.toml. See [repository trust](repository-trust.md) and [notifications](notifications.md). Credentials remain in protected local files. The templates include optional mTLS files, host scope and Pacman database name; use local TOML for additional advanced options.

## Security and verification

Bearer tokens exist only in JavaScript memory and are not written to localStorage, sessionStorage, cookies or URLs. A reload requires login again; language and theme preferences alone persist. An abandoned token expires under the backend session policy. Sign out to revoke the active token. No CORS is enabled. Remote evidence is rendered as text, not executable HTML. Apache enforces a same-origin CSP, nosniff, anti-framing, no-referrer and no-store headers. Do not loosen these headers to allow external scripts. TLS and deployment access controls remain the administrator's responsibility. There is no independent security audit.

The CI frontend smoke uses an isolated PostgreSQL 18 database, a native Ubuntu SSH inventory, actual Uvicorn, Apache HTTPS and Chromium. The browser test covers role-dependent navigation, host registration/editing, scan queuing, CVE filtering, malicious evidence text, internal repository template, user creation, localization and mobile layout. Successful browser tests upload screenshots using synthetic data as the patchbeacon-web-preview workflow artifact (retained for seven days). The CI certificate is self-signed and ignored only by the test client; never disable TLS verification in a real deployment.

Limitations: no direct graphical trust-key upload or activation of repository/notification policy changes, no host-specific ACLs, SSO or MFA, no automatic live refresh, no production Apache deployment certification. Unknown or absent findings must never be treated as evidence of remediation.

Password-based host registration is also supported: choose Password, enter the SSH password and independently verified SHA256 host fingerprint instead of credential file aliases. See [managed hosts](managed-hosts.md). Use HTTPS for production password entry.

## CVE catalogue

`GET /api/v1/cves?since=2026-01-01&limit=50&offset=0` lists unique CVE identifiers independently of hosts, from imported CSAF revisions and current Linux rules. Optional parameters: `since` (inclusive ISO UTC date), `cve` (exact ID), `include_undated=true`, `limit` (1–500), `offset`. Without a date filter, all locally known IDs are included. Returns `items`, `total`, `has_more`, `limit`, `offset`; total may be null on an empty page beyond offset zero. Vulnerability release/disclosure date takes precedence; earliest known vendor advisory date is an explicitly marked fallback. `effective_date` and `date_kind` describe the filter basis. Identifier years, import timestamps and modification dates are not interpreted as publication dates. OSV publication metadata is retained on new imports; older current rules may remain undated until their feed changes. This is not a complete worldwide CVE registry. All authenticated roles may read it.

## Scan diagnostics and original sources

Host lists and scan history show concrete PARTIAL causes from stored assessments: missing/stale feeds, missing release coverage, unresolved findings with counts and reasons, missing repository observations or failed live index verification with repository ID. Older assessments use retained evidence where available; missing historical detail is explicitly marked. The API returns `partial_reasons` on hosts and scan history. `GET /api/v1/cves/{cve}/links` returns links to imported CERT-Bund advisories (portal if identifiable, otherwise CSAF JSON) and distro CVE pages or errata from current rules. External links do not establish host applicability.

Official Ubuntu country mirrors matching `<cc>.archive.ubuntu.com/ubuntu` (including `de.archive.ubuntu.com`) are automatically recognized. PatchBeacon fetches the actual mirror via HTTPS and retains pinned Ubuntu archive signature, release identity, freshness and SHA256 checks. TLS or signature failures remain verification failures, with no silent fallback to HTTP or another mirror. Target APT configuration is not modified.

The vendor version check exposes `FIX_NEEDED`, `FIX_MET`, or `VERSION_UNDETERMINED` independently of confirmed applicability. Host and fleet findings prioritize missing fixes and support `version_match=FIX_NEEDED`. Unverified package provenance/stream remains UNKNOWN; version comparison does not establish provenance. Host assessments count distinct CVEs and packages below a matching vendor fix and packages with newer observed candidates. Rescan older assessments. Ubuntu's Canonical tar is streamed with separate limits (1 million members, 32 GiB declared expanded contents, 128 MiB per member); ZIP limits are unchanged. Limit failures report the type and actual size/count.

Host and fleet CVE views default to `finding_view=open`. Fix-version matches and confirmed patched/not-affected observations are hidden, while conflicting positive findings remain visible. Choose open, actionable, unresolved, resolved or all. Filtering applies per package-rule observation before pagination without deleting history. Non-comparable findings include `version_match_reason` after rescanning; missing usable fix versions do not establish non-applicability. Existing API clients retain all observations if they omit `finding_view`.

## Manual repository trust decision

Under Hosts > Repositories, observed repositories default to Trusted for cached version evidence. Administrators can reject or reaccept identifiable repositories without a key. Existing rejections remain in force. The API still accepts automatic to reset to the new trusted default. Decisions are persisted and audited, scoped to the same host, distribution/release and observed repository configuration including endpoint path identifiers. Only the latest inventory of a registered host can be edited. Accepted cached candidates receive a distinct evidence status; rejected repositories are excluded from fix and update recommendations on subsequent scans. No target package-manager settings or cryptographic verification requirements are changed, and installed provenance is not established. Historical assessments are unchanged; repository views show the currently applicable decision. Vendor domains are grouped independently of live status; unrecognized mirrors remain unclassified.

## Detailed vendor statuses

Ubuntu OSV synchronization also fetches Canonical's official VEX feed (`vex-ubuntu`) for required host releases. A VEX statement enriches an OSV rule without a fix boundary only for an exact matching CVE, source version, release and vendor channel with fresh feeds. Conflicts or missing VEX evidence are not guessed. Filters include vendor investigating, no fix available, fix deferred, fix in progress, no fix planned and vendor status unclear. Fixed observations remain hidden by default. Debian and Arch can also derive conditional no-fix findings from explicit affected rules without a fix boundary. Confirmed host applicability remains separate; no automatic provenance proof. Matching VEX status rules and snapshot metadata are retained; full original archives are optional under the storage policy. Catalog rule counts may include supplemental source rules. Existing assessments remain unchanged; rescan after synchronization.

## Ubuntu Pro fix channels

Vendor fixes use existing OSV ecosystem/PURL scope (e.g. `Ubuntu:Pro:26.04:LTS|distro=esm-apps/resolute`) and supplementary ESM version suffix detection to identify Ubuntu Pro, ESM Apps, ESM Infra, FIPS or real-time kernel. Missing fixes are distinguished as Fix requires Ubuntu Pro or Fix missing (Ubuntu Pro), the latter when a matching candidate is observed in an enabled, non-rejected ESM channel. The fix version shows its channel. ESM candidate checks require known Canonical endpoint path identifiers and release-specific suites; unrecognized mirrors, FIPS and realtime candidates remain unresolved. A higher ordinary version does not establish an ESM fix. Exact vendor fix version or a later ESM revision of the same version series remains conditional version evidence. Other fix channels can have separate findings. Subscription state, entitlement and installability are not established; no Pro credentials are read. Rescan after updating; existing rule archives can be reused.

Canonical also uses “being actively worked on” for ongoing remediation; it is imported as `FIX_IN_PROGRESS`. A VEX WIP statement exactly matching the open OSV reference PURL for the same source package, release, CVE and channel may also be displayed as publisher workflow if the installed version differs. This explicitly does not assess the installed version or assert a fix is available. Migration 0018 marks only the VEX projection stale and forces reprojection on the next synchronization without rewriting historical assessments.

For open Ubuntu OSV rules the matching VEX reference can supply the vendor workflow state even if the installed source version differs (needs evaluation, work in progress, deferred, no fix, no fix planned). Exact installed version takes precedence. CVE, source package, release and channel must agree. Missing/stale VEX feed and unmatched statements have distinct explanations. VEX has a separate 128 GiB expansion bound (OSV remains 32 GiB); archives are streamed without extraction to disk. Progress is logged every 8 GiB. Compressed download, member and entry limits remain bounded.

The host list, dashboard and current scan history refresh visible queued or running scans every five seconds. Open dialogs, focused controls, hidden tabs and in-flight requests are not interrupted. If storage preflight blocks a queued scan, it is recorded as a failed scan with an error code and stage; normal retry scheduling remains enabled.

## OK with limitations

A finished scan with only known conditional findings (fix boundary met, Ubuntu Pro channel, vendor investigation, work in progress/deferred, no fix available/planned) is displayed in green as OK – with limitations. Stored PARTIAL coverage and UNKNOWN findings remain unchanged; this does not establish cryptographic provenance or product stream. Regular missing fixes, missing/stale feeds, unclear vendor states, technical comparison failures and repository inventory problems prevent this display. Known limitations group distinct CVEs per state with rule counts expandable. The dashboard separates incomplete scans from known limitations. Older assessments without the breakdown are unchanged; rescan after updating. No schema change.
