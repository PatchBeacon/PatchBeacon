# PatchBeacon

[English](README.md)

[![License: SACL v1.0](https://img.shields.io/badge/license-SACL%20v1.0-blue.svg)](./license)

Zentrale Plattform zur Überwachung von Schwachstellen und Sicherheitsupdates in Linux-Infrastrukturen.

## Entwicklungsvorschau

Der erste Meilenstein umfasst einen nativen CSAF-Importer mit Python ab 3.11, PostgreSQL 18, konfigurierbaren BSI-Datenquellen, vollständiger erfasster Revisionshistorie und einem systemd-Timer mit 30 Minuten Intervall. PatchBeacon umfasst inzwischen Linux-Host-Scans, Repository Intelligence, Benachrichtigungen, eine versionierte REST-API und eine zweisprachige Apache-Weboberfläche. PatchBeacon ist noch nicht produktionsreif.

- [Automatische Installer für Ubuntu Server 24.04 und 26.04](docs/de/ubuntu-installer.md)
- [Installation und Konfiguration](docs/de/installation.md)
- [Backend-Architektur](docs/de/architecture.md)
- [Englische Dokumentation](docs/en/installation.md)

- [Linux-Monitoring und Distributionsabdeckung](docs/de/linux-monitoring.md)
- [Unterstützte Linux-Releases (ab 2018)](docs/de/supported-linux.md)
- [Live-Repository-Prüfung und Vertrauen](docs/de/repository-trust.md)
- [Zentrale Host-Verwaltung und CVE-Befundhistorie](docs/de/managed-hosts.md)
- [Notification Engine und Benachrichtigungskanäle](docs/de/notifications.md)
- [REST-API und Benutzerverwaltung](docs/de/rest-api.md)
- [Weboberfläche und Apache-Installation](docs/de/web-interface.md)

## KI-gestützte Entwicklung

Dieses Projekt wurde mithilfe künstlicher Intelligenz (KI) entwickelt. Der KI-generierte Quellcode wurde von einem Menschen überprüft. Die menschliche Überprüfung stellt keine Garantie für Fehlerfreiheit, Sicherheit oder Eignung für einen bestimmten Zweck dar.

## Lizenz

PatchBeacon steht unter der Source-Available Community License (SACL) v1.0. Private und kommerzielle interne Nutzung sowie interne Änderungen sind kostenlos gestattet. Unveränderte Versionen dürfen kostenlos weitergegeben werden. Die Weitergabe veränderter Versionen ist nicht gestattet. Für verbindliche Bedingungen gilt die englische [LICENSE](./license).
