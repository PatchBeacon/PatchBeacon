# Backend installation

[Deutsch](../de/installation.md)

PatchBeacon is currently an early development preview, not production-ready. It requires Python 3.11+, PostgreSQL 18, GnuPG, OpenSSH client, Git with SHA-256 repository support, CA certificates and a systemd-based Linux distribution. Use the distribution's package manager or the official PostgreSQL repository to install these prerequisites. Apache serves the native web frontend. For a fresh Ubuntu Server 24.04 or 26.04 installation, see the [automated installer](ubuntu-installer.md).

## 1. Prepare the database

On the PostgreSQL server, create a dedicated login and database (using psql as a PostgreSQL administrator):

```sql
CREATE ROLE patchbeacon LOGIN;
\password patchbeacon
CREATE DATABASE patchbeacon OWNER patchbeacon;
```

Choose a strong password when prompted. For remote databases, configure pg_hba.conf, firewall rules and trusted TLS certificates. Do not expose the database publicly.

## 2. Install the application

Run as root or use sudo. Keep application code owned by root, not the service user.

```bash
useradd --system --no-create-home --shell /sbin/nologin patchbeacon
git clone https://github.com/PatchBeacon/PatchBeacon.git /opt/patchbeacon
python3 -m venv /opt/patchbeacon/.venv
/opt/patchbeacon/.venv/bin/pip install /opt/patchbeacon/backend
install -d -m 0750 -o root -g patchbeacon /etc/patchbeacon
install -m 0640 -o root -g patchbeacon \
  /opt/patchbeacon/config/patchbeacon.example.toml /etc/patchbeacon/config.toml
```

Use the local path of nologin (usually /usr/sbin/nologin or /sbin/nologin). If the account already exists, skip its creation.

Edit /etc/patchbeacon/config.toml and set database.url to a valid psycopg URL, for example:

```text
postgresql+psycopg://patchbeacon:ENCODED_PASSWORD@db.example.org:5432/patchbeacon?sslmode=verify-full
```

Percent-encode special characters in the password. Use appropriate TLS settings for the environment. Alternatively provide PATCHBEACON_DATABASE_URL via the optional systemd environment file; the example TOML file must still exist. The systemd environment file is not loaded by manual CLI or Alembic commands; use the protected TOML database URL for manual setup, or supply the environment variable separately. Never commit credentials. Restrict configuration access to root and the service account.

## 3. Initialize the schema and test manually

```bash
cd /opt/patchbeacon/backend
sudo -u patchbeacon /opt/patchbeacon/.venv/bin/alembic upgrade head
sudo -u patchbeacon /opt/patchbeacon/.venv/bin/python -m patchbeacon sync
```

The first import may take longer than 30 minutes. Subsequent runs reuse remote update markers and HTTP validators. The default request rate is limited to five per second per public hostname; adjust csaf.requests_per_second in TOML if necessary. A provider returning HTTP 429 is deferred for the remainder of the current run or its cooldown period. All observed, accepted revisions are retained. Historical revisions no longer exposed by providers cannot be reconstructed.

## 4. Enable the service

```bash
install -m 0644 /opt/patchbeacon/deploy/systemd/patchbeacon-sync.* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now patchbeacon-sync.timer
systemctl start patchbeacon-sync.service
systemctl list-timers patchbeacon-sync.timer
journalctl -u patchbeacon-sync.service -f
```

The timer runs at minutes 00 and 30 with a short randomized delay. Active runs never overlap. Partial failures produce a non-zero exit status and are retried on later scheduled runs. Review sync_runs in PostgreSQL for import statistics.

## Security and current limitations

Only public WHITE/CLEAR feeds and unlabelled public directories are supported. Non-public labelled documents are rejected. The importer validates official JSON schemas and checks supported secure hashes and OpenPGP for trusted providers; key trust currently derives from HTTPS metadata, not independently pinned fingerprints. Providers may have different licensing terms. The importer does not yet implement all CSAF semantic conformance tests or all archive formats. Restrict network egress where possible; use a dedicated service identity and review provider trust before production use.

Run unit tests from backend with the virtual environment Python:

```bash
/opt/patchbeacon/.venv/bin/python -m unittest discover -s tests -v
```

The persistence integration test requires PATCHBEACON_TEST_DATABASE_URL pointing to a disposable migrated PostgreSQL database, never production.

## Upgrade an existing backend

Stop the API service if enabled and all enabled PatchBeacon timers (including the host scan and notification timers) and let active synchronizations and host scans finish before updating. Back up PostgreSQL and the protected configuration. Pull the new code, reinstall the backend in the virtual environment and run alembic upgrade head as the service user with the configured database URL. Migrations 0004/0005 backfill normalized data from existing revisions and may take time on large databases. They require a live database. Re-enable the timer only after migration succeeds. Do not start an old collector against a newly migrated schema or a new collector before migration completes.

For managed monitoring, follow [managed hosts](managed-hosts.md) to register SSH targets and activate patchbeacon-host-scan.timer after upgrading to the latest schema. Install rpm/rpmkeys on the collector if RPM package signature verification is required. Enable the Linux vendor feed timers separately as described in [Linux monitoring](linux-monitoring.md).

For optional outbound notifications, follow [notifications](notifications.md) and enable patchbeacon-notification.timer after configuring recipients and migrating to schema 0011. No outbound notification channel is enabled by default.

To enable the versioned REST API, migrate to schema 0012, install the new Python dependencies, bootstrap a local administrator and follow [REST API](rest-api.md) for the loopback Uvicorn service and Apache HTTPS proxy. Update the installed host-scan unit to remove its aggregate timeout and reload systemd.

Install the native Apache frontend using [web interface](web-interface.md). Publish only the frontend directory and use patchbeacon-web.example.conf instead of the API-only proxy snippet.
