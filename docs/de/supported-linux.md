# Unterstützte Linux-Systeme

[English](../en/supported-linux.md)

Stand: 23. Dezember 2026. Zielumfang für die Überwachung: reguläre Release-Reihen, die erstmals ab dem 1. Januar 2018 veröffentlicht wurden. Point Releases einer älteren Reihe (z. B. Debian 9, Ubuntu 16.04, SLES 12) bleiben ausgeschlossen. Explizite Ausnahme: RHEL 7.0–7.9. Rolling Releases sind ein Sonderfall: aktuelle Installationen und veröffentlichte Stände ab 2018, keine Aussage über das ursprüngliche Installationsdatum.

Die Liste beschreibt den Zielumfang, nicht eine Zertifizierung jedes Releases. Abgekündigte Versionen bleiben im Zielumfang, sofern Daten verfügbar sind. Die CVE-Datenadapter sind implementiert, aber nicht für jede Release-/Architektur-Kombination live getestet. Bei fehlenden Daten gilt UNKNOWN. Kali und Manjaro haben derzeit nur Referenzabgleiche, keine bestätigende native CVE-Quelle.

| Distribution | Release-Versionen | CVE-Adapter | Release-Quelle |
|---|---|---|---|
| Debian | 10 (Buster), 11 (Bullseye), 12 (Bookworm), 13 (Trixie) | Debian Security Tracker | [Hersteller](https://www.debian.org/releases/) |
| Ubuntu | 18.04 LTS, 18.10, 19.04, 19.10, 20.04 LTS, 20.10, 21.04, 21.10, 22.04 LTS, 22.10, 23.04, 23.10, 24.04 LTS, 24.10, 25.04, 25.10, 26.04 LTS, 26.10 | OSV | [Hersteller](https://wiki.ubuntu.com/Releases) |
| openSUSE | Leap 15.0–15.6, 16.0–16.1; Tumbleweed / Slowroll | OSV | [Hersteller](https://en.opensuse.org/openSUSE:Roadmap) |
| SLES / SLES for SAP | 15 GA, SP1–SP7; 16.0–16.1 | OSV | [Hersteller](https://www.suse.com/lifecycle/) |
| RHEL | 7.0–7.9, 8.0–8.10, 9.0–9.9, 10.0–10.3 | OSV | [Hersteller](https://access.redhat.com/kb/3078) |
| Fedora | 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45 | updateinfo | [Hersteller](https://fedoramagazine.org/announcing-fedora-linux-45/) |
| Arch Linux | Rolling; ISO 2018.01.01–2026.12.01 | Arch Security Tracker | [Hersteller](https://archlinux.org/releng/releases/) |
| Manjaro | Rolling; 17.x point releases from 2018, 18.x–26.x (26.1 series) | Arch nur Referenz | [Hersteller](https://forum.manjaro.org/t/manjaro-26-1-bian-may-released/189526) |
| Kali Linux | Rolling; 2018.1–2026.3 (published images) | Debian nur Referenz | [Hersteller](https://www.kali.org/releases/) |
| Rocky Linux | 8.4–8.10, 9.0–9.9, 10.0–10.3 | OSV | [Hersteller](https://docs.rockylinux.org/releases/) |
| AlmaLinux | 8.3–8.10, 9.0–9.9, 10.0–10.3 | OSV | [Hersteller](https://wiki.almalinux.org/release-notes/) |

Versionsintervalle umfassen alle tatsächlich veröffentlichten stabilen Zwischenversionen, nicht Betas oder zukünftige Releases. Debian-Punktupdates und Ubuntu-LTS-Punktupdates gehören zur jeweiligen Release-Reihe. Siehe [Linux-Monitoring](linux-monitoring.md).
