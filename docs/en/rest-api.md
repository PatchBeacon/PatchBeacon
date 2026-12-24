# REST API and local user management

[Deutsch](../de/rest-api.md)

The versioned API uses FastAPI and Uvicorn, with PostgreSQL-backed local accounts and revocable opaque bearer sessions. It requires the latest backend and schema migration 0013 or later. The API does not expose public registration. Manual installation has no default account; the [Ubuntu installer](ubuntu-installer.md) creates Admin with a mandatory initial password replacement on an empty database.

## Install and bootstrap

Stop active PatchBeacon timers/services before upgrading the Python environment and migrating to head, following [installation](installation.md). Create the first administrator interactively as the service account:

```bash
sudo -u patchbeacon /opt/patchbeacon/.venv/bin/python -m patchbeacon api-bootstrap-admin --username admin
```

The password is prompted twice without echo, not passed on the command line. Bootstrap is allowed only when the user table is empty. Passwords must be 12–256 characters (at most 1024 UTF-8 bytes). A trusted local operator can recover an account with the interactive api-reset-password --username NAME command. No public reset endpoint is provided.

Install and start the API service:

```bash
sudo install -m 0644 /opt/patchbeacon/deploy/systemd/patchbeacon-api.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now patchbeacon-api.service
```

The service binds to 127.0.0.1:8765 only. Include [the Apache proxy example](../../deploy/apache/patchbeacon-api.example.conf) inside an existing HTTPS-only VirtualHost with a valid certificate, mod_proxy, mod_proxy_http and mod_headers. Restrict access to your management network. Do not expose Uvicorn directly or publish the API over plaintext HTTP. The loopback listener assumes trusted local OS users. Use the same HTTPS origin for the frontend; no CORS configuration is enabled. Never log Authorization headers or request bodies. The example is a proxy snippet, not a complete TLS VirtualHost or frontend.

## Roles

| Permission | admin | operator | viewer |
|---|---|---|---|
| Read hosts, inventory, repositories, CVEs and notifications | yes | yes | yes |
| Request a scan of an enabled host | yes | yes | no |
| Register, replace, enable or disable hosts | yes | no | no |
| Create users, change roles, disable accounts and reset passwords | yes | no | no |
| Read administrative audit entries | yes | no | no |

Roles apply to the entire instance. Per-host/group permissions, SSO, MFA and LDAP are not implemented. Administrators are trusted infrastructure operators, not untrusted tenants. Never give an untrusted party host registration permissions.

## Authentication

POST /api/v1/auth/login accepts JSON with username and password and returns access_token, token_type, expires_at and role. Send the token on each protected request in Authorization: Bearer TOKEN. Do not put credentials in URLs or store browser tokens in persistent localStorage. The native frontend holds tokens in memory only. See [web interface](web-interface.md). Tokens are generated with 32 random bytes, expire after eight hours and are stored only as SHA-256 digests. Passwords use Argon2id (64 MiB, 3 iterations, parallelism 2). Login is limited to five unsuccessful attempts per known enabled account in a 15-minute window and 60 attempts per minute across the instance. Successful login clears the account counter. This simple rate limiter can be abused to temporarily deny login; keep the API restricted and add proxy-level protection as appropriate.

POST /auth/logout revokes the current token. POST /auth/password accepts old_password and new_password and revokes all sessions on success. Role, enabled status or password changes also revoke all affected sessions. In-flight requests can finish after revocation. The last enabled administrator cannot be disabled or demoted. Usernames are case-sensitive. An installer account awaiting initial password replacement may only inspect its session, change its password or sign out; all other authenticated endpoints reject it. Administrative user changes, scan requests and host changes are recorded with actor, action, target and time, without credential contents.

Use the authenticated GET /api/v1/openapi.json endpoint for the full schema. Interactive Swagger and ReDoc pages are disabled. The unauthenticated health endpoint reveals only a static status, not database readiness.

## Endpoints

All paths below are relative to /api/v1.

| Method and path | Minimum role |
|---|---|
| GET /health | public |
| POST /auth/login | public |
| GET /auth/me; POST /auth/logout; POST /auth/password | viewer |
| GET /overview; GET /hosts; GET /findings | viewer |
| GET /hosts/{host_key}/config | admin |
| GET /hosts/{host_key}/history | viewer |
| GET /hosts/{host_key}/cves/{cve} | viewer |
| GET /assessments/{assessment_id} | viewer |
| GET /snapshots/{snapshot_id}/packages | viewer |
| GET /snapshots/{snapshot_id}/repositories | viewer |
| GET /cves/{cve}/advisories | viewer |
| GET /notifications; GET /openapi.json | viewer |
| POST /hosts/{host_key}/scan | operator |
| POST /hosts/{host_key}; PUT /hosts/{host_key} | admin |
| PATCH /hosts/{host_key}/state | admin |
| GET /users; POST /users; PATCH /users/{username} | admin |
| GET /audit | admin |
| GET /configuration/repositories; GET /configuration/notifications | admin |

Most listing routes accept limit (1–500) and offset. Assessment findings can be filtered by cve and status. Repository report and assessment summary can be large on large hosts. A 32 KiB request body limit applies to JSON mutation requests; streaming bodies are not accepted. The API returns 401 for unauthenticated requests, 403 for denied roles, 404 for absent resources, 409 for conflicting changes or busy resources, 422 for invalid JSON schema and 429 for global login rate limits. Domain validation errors return 400. Detailed validation errors are intentionally not echoed to avoid disclosing secrets.

## Host configuration

POST /hosts/{host_key} creates a host. PUT replaces its settings without deleting history. An administrator must first provision the SSH private key (0600), verified known_hosts file and optional policy file locally. Host input uses basenames in /etc/patchbeacon/ssh for identity_file and known_hosts; optional live_policy selects a basename in /etc/patchbeacon/repository-policies. Symlinks and path traversal are rejected. The directories and files must be administrator-controlled and readable by the service; the API does not upload, return or create key material.

Example body:

```json
{
  "hostname": "server01.example.internal",
  "username": "monitor",
  "identity_file": "server-01.key",
  "known_hosts": "known_hosts",
  "interval_minutes": 30,
  "scan_timeout_seconds": 600
}
```

Other optional fields: port, cache_only, live_policy, verify_installed, upstream_release. scan_timeout_seconds may be omitted to use the global scheduler deadline. PATCH /hosts/{host_key}/state accepts {"enabled":false} or true. Disabling clears an outstanding scan request and preserves history. Repeated scan requests coalesce into a durable boolean request flag; POST /hosts/{host_key}/scan returns 202 and the scheduler prioritizes queued enabled hosts. It does not execute SSH inside the HTTP service. A request during a scan may schedule a follow-up scan. The host timer must be enabled.

## Operational limitations

The API shares the existing service identity/database role and exposes instance-wide read access to authenticated users. Use a protected single-administrator-domain deployment. Separate least-privilege database roles, per-host ACLs, stronger anti-abuse controls, MFA/SSO, native notification policy editing, automatic key enrollment remain future work. The native browser frontend is available; see [web interface](web-interface.md). This implementation is not an independent security audit. Production TLS certificates and network restrictions must be configured by the administrator. The backend tests exercise PostgreSQL, authorization and local HTTP; they do not certify every Apache/TLS deployment.

See [managed hosts](managed-hosts.md) and [notifications](notifications.md).

## CVE catalogue

`GET /api/v1/cves?since=2026-01-01&limit=50&offset=0` lists unique CVE identifiers independently of hosts, from imported CSAF revisions and current Linux rules. Optional parameters: `since` (inclusive ISO UTC date), `cve` (exact ID), `include_undated=true`, `limit` (1–500), `offset`. Without a date filter, all locally known IDs are included. Returns `items`, `total`, `has_more`, `limit`, `offset`; total may be null on an empty page beyond offset zero. Vulnerability release/disclosure date takes precedence; earliest known vendor advisory date is an explicitly marked fallback. `effective_date` and `date_kind` describe the filter basis. Identifier years, import timestamps and modification dates are not interpreted as publication dates. OSV publication metadata is retained on new imports; older current rules may remain undated until their feed changes. This is not a complete worldwide CVE registry. All authenticated roles may read it.

## Scan diagnostics and original sources

Host lists and scan history show concrete PARTIAL causes from stored assessments: missing/stale feeds, missing release coverage, unresolved findings with counts and reasons, missing repository observations or failed live index verification with repository ID. Older assessments use retained evidence where available; missing historical detail is explicitly marked. The API returns `partial_reasons` on hosts and scan history. `GET /api/v1/cves/{cve}/links` returns links to imported CERT-Bund advisories (portal if identifiable, otherwise CSAF JSON) and distro CVE pages or errata from current rules. External links do not establish host applicability.
