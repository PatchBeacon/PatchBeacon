# Automated Ubuntu Server 26.04 installer

[Deutsch](../de/ubuntu-installer.md)

The installer is intended for a fresh, trusted Ubuntu Server 26.04 LTS system with systemd. It checks installed APT packages and installs only missing packages. PostgreSQL 18 is obtained from the Ubuntu repositories; the service uses a local Unix socket with peer authentication. Python dependencies are installed into a private virtual environment. No system-wide pip install, third-party APT repository, container or Node build is required.

## Installation

Download and review the script before running it as root:

```bash
curl -fL https://raw.githubusercontent.com/PatchBeacon/PatchBeacon/main/deploy/install-ubuntu-26.04.sh -o install-ubuntu-26.04.sh
less install-ubuntu-26.04.sh
sudo bash install-ubuntu-26.04.sh
```

If curl is absent, install it with sudo apt install curl first, or download the script using a browser. The installer fetches main from the official repository on a fresh install and verifies the checked-out commit. Use --revision SHA to pin a specific reviewed commit (40 or 64 lowercase hex characters). Re-running keeps the existing checkout; release upgrades follow the manual guide.

The installer provisions the patchbeacon non-login service user, PostgreSQL database and role, a venv, configuration directories, a pre-migration database backup, Alembic schema, Apache frontend and systemd services/timers. It checks HTTPS and the API health endpoint before enabling timers. Initial CSAF and Linux feed imports are requested asynchronously; data availability depends on the providers. Use --no-initial-import to skip explicitly starting imports; timers are still enabled.

## First sign-in

By default the HTTPS listener is bound to 127.0.0.1:8443. From an administrator workstation with an existing SSH login to the collector:

```bash
ssh -N -L 8443:127.0.0.1:8443 YOUR_SSH_USER@SERVER_IP
```

Open https://localhost:8443/ and sign in as Admin with the initial password Administrator (case-sensitive). These are web application credentials, not an Ubuntu or SSH login. Independently verify the SHA-256 fingerprint printed by the installer before trusting its self-signed certificate. The initial account must replace its password before any other protected API operation is available. The new password must have at least 12 characters and must differ from the initial password. Existing users and passwords are not reset by repeated installations.

## Management-network access

For direct access, choose a DNS name or IPv4 address that matches the TLS certificate from the outset. For example, on the initial installation:

```bash
sudo bash install-ubuntu-26.04.sh --server-name patchbeacon.example.internal
```

For first sign-in through the tunnel, resolve that name to 127.0.0.1 on your workstation temporarily and open https://patchbeacon.example.internal:8443/. The generated certificate includes localhost, 127.0.0.1 and the selected name.

After changing the initial password, rerun with the same options plus an explicitly authorized IPv4 subnet:

```bash
sudo bash install-ubuntu-26.04.sh --server-name patchbeacon.example.internal --allow-cidr 192.168.10.0/24
```

Substitute your actual management network; multiple --allow-cidr options are permitted. Requests outside these networks (except local access) are denied by Apache. The installer refuses remote exposure while any enabled initial-password account is pending. It does not change firewall rules. A dedicated patchbeacon-web.service Apache instance uses its own configuration and listener. It does not reload, stop or alter the system Apache sites, ports.conf or firewall. A rerun briefly interrupts PatchBeacon itself. Use --port to select a free dedicated port; default 8443. For an existing trusted certificate provide both --tls-cert and --tls-key using absolute paths; the certificate must be trusted by the server's system CA store and match --server-name. The installer never disables certificate verification. Provide the same options on each rerun, otherwise the listener defaults to local access.

## Paths and operation

| Path | Purpose |
|---|---|
| /opt/patchbeacon | Application checkout and .venv |
| /etc/patchbeacon/config.toml | Protected application configuration |
| /etc/patchbeacon/ssh | Locally provisioned SSH key aliases |
| /etc/patchbeacon/trusted-keys | Repository trust keys |
| /etc/patchbeacon/secrets | Local notification/repository secrets |
| /var/www/patchbeacon | Static frontend only |
| /etc/patchbeacon/apache.conf | Dedicated HTTPS configuration |
| /var/backups/patchbeacon | Root-only pre-migration database dumps |

```bash
systemctl list-timers 'patchbeacon-*'
systemctl status patchbeacon-api.service patchbeacon-web.service
sudo tail -n 50 /var/log/patchbeacon-web/error.log
journalctl -u patchbeacon-sync -u patchbeacon-linux-sync -f
```

The installer does not invent remote SSH credentials, repository trust keys, mail recipients or webhook secrets. Configure those separately following [managed hosts](managed-hosts.md), [repository trust](repository-trust.md) and [notifications](notifications.md). No packages are installed on monitored target hosts.

## Limits

This is a development-preview installer, not an automatic release upgrader or uninstaller. It refuses to adopt unrelated existing installation paths, PostgreSQL names or multiple PostgreSQL 18 clusters. It preserves application configuration but requires the local database setup it created; custom external database deployments use the [manual installation](installation.md). No automatic rollback of migrated data is provided. If setup fails, inspect the reported error before retrying. Backups accumulate; review retention and disk space. Package dependencies and network access to Ubuntu, GitHub and Python package indexes are required. The installer CI runs on an actual Ubuntu 26.04 runner with native systemd, PostgreSQL and Apache.
