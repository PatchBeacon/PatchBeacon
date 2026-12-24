# PatchBeacon

[Deutsch](README.de.md)

[![License: SACL v1.0](https://img.shields.io/badge/license-SACL%20v1.0-blue.svg)](./license)

A centralized vulnerability and patch monitoring
platform for Linux infrastructures.


## Development preview

The first milestone is a native Python 3.11+ CSAF collector with PostgreSQL 18, a configurable BSI CERT-Bund and aggregator connection, immutable revision storage, and a 30-minute systemd timer. The project now includes Linux host scanning, repository intelligence, notifications, a versioned REST API and a bilingual Apache web interface. It is not production-ready yet.

- [Automated Ubuntu Server 24.04 and 26.04 installers](docs/en/ubuntu-installer.md)
- [Installation and configuration](docs/en/installation.md)
- [Backend architecture](docs/en/architecture.md)
- [German documentation](docs/de/installation.md)

- [Linux monitoring and distribution coverage](docs/en/linux-monitoring.md)
- [Supported Linux releases (2018+)](docs/en/supported-linux.md)
- [Live repository verification and trust](docs/en/repository-trust.md)
- [Managed hosts and CVE assessment history](docs/en/managed-hosts.md)
- [Notification engine and channels](docs/en/notifications.md)
- [REST API and user management](docs/en/rest-api.md)
- [Web interface and Apache deployment](docs/en/web-interface.md)

## AI-assisted development

This project was developed with the assistance of artificial intelligence (AI). The AI-generated source code has been reviewed by a human. Human review does not constitute a guarantee of correctness, security, or fitness for a particular purpose.

## License

This project is licensed under the **Source-Available Community License (SACL) v1.0**.

### You are free to

- Use the software for personal and commercial purposes at no cost.
- Self-host the software within your organization.
- Inspect and modify the source code for internal use.
- Redistribute unmodified copies of the software free of charge.
- Contribute improvements through official contribution channels.

### You are not permitted to

- Distribute modified versions of the software.
- Sell or commercially redistribute the software.
- Offer the software as a paid hosted or managed service.
- Rebrand and distribute the software as your own product.
- Remove copyright or attribution notices.

This project is source-available and is not licensed under an OSI-approved open-source license.

Additional enterprise features may be offered under a separate commercial license.

See the [LICENSE](./license) file for the complete license terms.
