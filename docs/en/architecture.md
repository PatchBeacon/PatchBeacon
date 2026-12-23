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
