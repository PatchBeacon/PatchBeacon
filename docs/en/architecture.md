# Backend architecture

[Deutsch](../de/architecture.md)

PatchBeacon separates provider discovery, HTTP transport, document enumeration, validation, integrity verification and PostgreSQL persistence. The importer is invoked once by a CLI and scheduled by systemd. The future web application will use an independent API and language resources; English is the default language and German is a separate translation.

## Ingestion

1. Read the direct BSI CERT-Bund provider metadata and the BSI aggregator listing.
2. Enumerate public ROLIE feeds and directory indexes.
3. Compare published update markers and HTTP validators. Re-download each document at least every seven days of successful operation to detect changes not reflected in markers.
4. Verify available secure checksums and detached OpenPGP signatures; require both for declared trusted providers. Validate against the supported CSAF schema.
5. Write each distinct revision and its CVE records in one transaction. Update the source cache only after successful validation and persistence.

An advisory is currently identified by provider metadata URL and tracking ID. Revisions are deduplicated by SHA-256 of the original bytes. Source identity is not yet unified across provider aliases or mirrors. JSONB preserves structured content; BYTEA preserves exact downloaded bytes. Historical revisions already removed by a publisher cannot be recovered.

## Database

- providers: source metadata URL and publisher name.
- advisories: stable identity within a provider.
- advisory_revisions: version, release and import time, SHA-256, full JSON, original bytes and available cryptographic evidence.
- revision_vulnerabilities: CVE identifiers and complete vulnerability objects per revision.
- document_sync_state: remote validators and successful check time.
- sync_runs: run status, start/end timestamps and counters.

## Security model

Treat downloaded documents as untrusted input. Never execute embedded content or render raw HTML. Only public WHITE/CLEAR feeds and unlabelled public directories are supported; explicitly restricted documents are rejected. HTTPS requests pin DNS addresses to public IPs, keep the original TLS hostname and reject private destinations and excessive response sizes. Use an outbound firewall as defense in depth. The current trust model follows HTTPS metadata and its advertised OpenPGP fingerprints; independent fingerprint pinning and full CSAF semantic conformance are not implemented. Do not treat an unsigned revision as cryptographically verified.

## Deployment

The application requires no Apache server for ingestion. Apache will serve the future web frontend. PostgreSQL may run locally or on a separate server. The systemd service runs with an unprivileged user and a timer triggers every 30 minutes. A PostgreSQL advisory lock prevents overlapping runs.

## Normalized advisory data

Migrations 0004 and 0005 derive relational projections from every stored revision, including older revisions. The original JSON and bytes remain unchanged. Products retain their branch hierarchy and CSAF 2.0 relationships or CSAF 2.1 product paths. The indexed revision_product_identifiers table stores all CPE and PURL identifiers (including multiple PURLs in CSAF 2.1). Product IDs are document-local and must always be joined with revision_id.

Product status, CVSS v2/v3/v4 metrics and remediations retain their vulnerability ordinal and product scope. The revision_remediation_products view expands explicitly listed product groups and removes duplicate assignments; unscoped or unresolved targets are not inferred to apply to every product. The latest_advisory_revisions view selects by release date, then import time and revision ID, so a late-arriving older revision cannot displace a newer one. This is a deterministic selection rule, not a global CVE severity ranking.

Example: find products reported affected in the latest revision of each advisory:

```sql
SELECT v.cve_id, p.name, s.status
FROM latest_advisory_revisions l
JOIN revision_product_statuses s ON s.revision_id = l.revision_id
JOIN revision_vulnerabilities v ON v.revision_id = s.revision_id
  AND v.ordinal = s.vulnerability_ordinal
JOIN revision_products p ON p.revision_id = s.revision_id
  AND p.product_id = s.product_id
WHERE s.status = 'known_affected';
```

A vendor_fix remediation is a publisher's statement, not proof that a package is available in a particular Linux repository or installed on a host. Package manager version comparison and host/repository correlation are implemented as separate components. Non-CVSS metrics remain in the original document.

## Repository Intelligence

Host snapshots now have repository scans, configured sources and cached candidates. Migrations 0007/0008 preserve observations independently of CSAF and vendor feed history. The repository intelligence projection compares package-manager-specific candidate versions against CVE fix boundaries, but does not infer a third-party package's applicability or a live update from a cache match. See [Linux monitoring](linux-monitoring.md).

Live repository verification adds independently pinned signing keys, signed index verification and package download integrity/identity evidence to the same snapshot. See [repository trust](repository-trust.md).

## Managed host scheduling and assessment history

Migration 0010 introduces a stable host registry, scan lifecycle and append-only assessment observations. A batch session advisory lock coordinates the systemd due-host scheduler; a bounded worker pool and independent host locks coordinate concurrent managed scans and configuration changes. A repeatable-read assessment captures exact feed revisions and rule content; completed scan records and findings are persisted in a single transaction. Interrupted workers are detected on subsequent scheduler runs. See [managed hosts](managed-hosts.md).

## Notification engine

Migration 0011 adds a deduplicated event ledger, channel enrollment and a durable delivery queue. Managed scan completion and event inserts share a transaction; a separate systemd dispatcher sends opt-in TLS SMTP or signed HTTPS webhook notifications with bounded retries. See [notifications](notifications.md).

## API and supervised worker isolation

Migration 0012 adds optional per-host deadlines, durable scan requests, local users, hashed sessions, login limits and administrative audit entries. The scheduler supervises dedicated Linux process groups, with a default 600-second host deadline. FastAPI exposes versioned JSON routes with global admin/operator/viewer roles; Uvicorn binds to loopback behind Apache HTTPS. API requests queue scans instead of executing SSH. See [REST API](rest-api.md).

## Native frontend

The static HTML/CSS/JavaScript module frontend is served by Apache on the same HTTPS origin as /api/v1. Runtime language and theme selection require no build service. Bearer sessions live in browser memory only. API RBAC remains authoritative. See [web interface](web-interface.md).
