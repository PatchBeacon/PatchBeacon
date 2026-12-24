# Automated Ubuntu Server 24.04 and 26.04 installers

[Deutsch](../de/ubuntu-installer.md)

The installer is intended for a fresh, trusted Ubuntu Server 24.04 or 26.04 LTS system with systemd. It checks installed APT packages and installs only missing packages. Ubuntu 26.04 obtains PostgreSQL 18 from Ubuntu repositories. Ubuntu 24.04 (Noble) ships PostgreSQL 16; the installer first checks for existing PostgreSQL 18 packages or available candidates. Only if unavailable does it add the official PostgreSQL APT repository (noble-pgdg) on amd64, arm64 or ppc64el, verify its published primary signing fingerprint, scope the key using Signed-By, and prefer Ubuntu packages for unrelated dependencies via APT pinning. Existing source configuration is not overwritten. PostgreSQL 16 clusters are not migrated or removed. The service uses a local Unix socket with peer authentication. New PatchBeacon databases are explicitly created with UTF-8 encoding, even if an existing PostgreSQL cluster uses another default. A pre-existing non-UTF-8 PatchBeacon database is rejected rather than silently converted. Python dependencies are installed into a private virtual environment. No system-wide pip install, container or Node build is required. The additional official PGDG repository is needed only on 24.04 when no existing source provides PostgreSQL 18.

## Installation

Download the installer matching the installed Ubuntu version and review it before running as root. For 24.04:

```bash
curl -fL https://raw.githubusercontent.com/PatchBeacon/PatchBeacon/main/deploy/install-ubuntu-24.04.sh -o install-ubuntu-24.04.sh
less install-ubuntu-24.04.sh
sudo bash install-ubuntu-24.04.sh
```

For 26.04:

```bash
curl -fL https://raw.githubusercontent.com/PatchBeacon/PatchBeacon/main/deploy/install-ubuntu-26.04.sh -o install-ubuntu-26.04.sh
less install-ubuntu-26.04.sh
sudo bash install-ubuntu-26.04.sh
```

If curl is absent, install it with sudo apt install curl first, or download the script using a browser. The installer fetches main from the official repository on a fresh install and verifies the checked-out commit. Use --revision SHA to pin a specific reviewed commit (40 or 64 lowercase hex characters). Re-running keeps the existing checkout; release upgrades follow the manual guide.

The installer provisions the patchbeacon non-login service user, PostgreSQL database and role, a venv, configuration directories, a pre-migration database backup, Alembic schema, Apache frontend and systemd services/timers. It checks HTTPS and the API health endpoint before enabling timers. Initial CSAF and Linux feed imports are requested asynchronously; data availability depends on the providers. Use --no-initial-import to skip explicitly starting imports; timers are still enabled.

## First sign-in and network access

By default, Apache listens on all IPv4 interfaces (0.0.0.0:8443). The API remains bound to 127.0.0.1:8765. The installer discovers directly attached RFC1918 private IPv4 networks and authorizes those networks and local requests in Apache. It prints the preferred private address as the URL; the generated certificate covers the detected private IPv4 addresses and localhost. LAN access is available even before the initial password change: install only on a trusted LAN, change the publicly known default password immediately, and never forward this listener from the internet.

Open the printed HTTPS URL (for example https://192.168.2.200:8443/) and sign in as Admin with the initial password Administrator (case-sensitive). Independently verify the printed SHA-256 certificate fingerprint before trusting it. Password replacement remains mandatory before other protected API operations. Existing accounts and passwords are preserved.

## Optional network settings

- `--local-only`: loopback-only access via an SSH tunnel.
- `--bind-address IPv4`: optionally bind one assigned private IPv4 address and loopback instead.
- `--allow-cidr IPv4/CIDR`: replace detected networks with explicitly authorized management subnets; repeatable. While the initial password is pending, only subnets of directly attached private networks are permitted.
- `--server-name NAME`: specify the DNS name or IPv4 address used for the certificate and URL.
- `--tls-cert FILE --tls-key FILE`: provide a matching TLS certificate trusted by the server system CA store.
- `--port PORT`: dedicated HTTPS port, default 8443.

The firewall is not modified automatically. If UFW is active, an administrator can explicitly authorize their subnet, for example `sudo ufw allow from 192.168.2.0/24 to any port 8443 proto tcp`. The dedicated Apache instance does not modify other sites. Re-running the installer updates the listener, ACL and generated certificate for current addresses without deleting data or resetting passwords. Old certificates are preserved; the active certificate path is in /etc/patchbeacon/apache.conf. Rerun after DHCP address changes to refresh SANs and ACLs. IPv6 access is not enabled by this configuration.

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

This is a development-preview installer, not an automatic release upgrader or uninstaller. It refuses to adopt unrelated existing installation paths, PostgreSQL names or multiple PostgreSQL 18 clusters. It preserves application configuration but requires the local database setup it created; custom external database deployments use the [manual installation](installation.md). No automatic rollback of migrated data is provided. If setup fails, inspect the reported error before retrying. Backups accumulate; review retention and disk space. Package dependencies and network access to Ubuntu, GitHub and Python package indexes are required. Installer CI covers Ubuntu 24.04 and 26.04 runners with native systemd, PostgreSQL and Apache. Use the script matching your OS version throughout the examples. The 24.04 installer leaves existing PostgreSQL clusters and manually configured APT sources in place; shared PostgreSQL libraries and cluster-management packages may need to be updated to compatible versions. For more information see the [official PostgreSQL APT instructions](https://www.postgresql.org/download/linux/ubuntu/).

## Existing service account

For a fresh deployment with an existing unused local identity dedicated to PatchBeacon, explicitly pass `--reuse-service-account` (for example `sudo bash install-ubuntu-26.04.sh --reuse-service-account`; use the script matching your OS). The account must be a locked system user without a login shell, running processes or supplementary groups, and the group must not be shared. Existing account settings are unchanged. Unmanaged application directories and database objects are still not adopted.
