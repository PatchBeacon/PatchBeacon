# Supported Linux systems

[Deutsch](../de/supported-linux.md)

As of December 23, 2026. Monitoring target scope: stable release series first published on or after January 1, 2018. Point updates of older series (such as Debian 9, Ubuntu 16.04, SLES 12) remain excluded. Explicit exception: RHEL 7.0–7.9. Rolling releases are an exception: current installations and published snapshots from 2018 onward; the original installation date is not inferred.

This matrix describes the target scope, not certification of every release. EOL releases remain in scope where data exists. CVE adapters are implemented but not live-tested for every release/architecture combination. Missing data means UNKNOWN. Kali and Manjaro currently have reference-only cross-checks, not definitive native CVE sources.

| Distribution | Release versions | CVE adapter | Release source |
|---|---|---|---|
| Debian | 10 (Buster), 11 (Bullseye), 12 (Bookworm), 13 (Trixie) | Debian Security Tracker | [Project](https://www.debian.org/releases/) |
| Ubuntu | 18.04 LTS, 18.10, 19.04, 19.10, 20.04 LTS, 20.10, 21.04, 21.10, 22.04 LTS, 22.10, 23.04, 23.10, 24.04 LTS, 24.10, 25.04, 25.10, 26.04 LTS, 26.10 | OSV | [Project](https://wiki.ubuntu.com/Releases) |
| openSUSE | Leap 15.0–15.6, 16.0–16.1; Tumbleweed / Slowroll | OSV | [Project](https://en.opensuse.org/openSUSE:Roadmap) |
| SLES / SLES for SAP | 15 GA, SP1–SP7; 16.0–16.1 | OSV | [Project](https://www.suse.com/lifecycle/) |
| RHEL | 7.0–7.9, 8.0–8.10, 9.0–9.9, 10.0–10.3 | OSV | [Project](https://access.redhat.com/kb/3078) |
| Fedora | 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45 | updateinfo | [Project](https://fedoramagazine.org/announcing-fedora-linux-45/) |
| Arch Linux | Rolling; ISO 2018.01.01–2026.12.01 | Arch Security Tracker | [Project](https://archlinux.org/releng/releases/) |
| Manjaro | Rolling; 17.x point releases from 2018, 18.x–26.x (26.1 series) | Arch reference only | [Project](https://forum.manjaro.org/t/manjaro-26-1-bian-may-released/189526) |
| Kali Linux | Rolling; 2018.1–2026.3 (published images) | Debian reference only | [Project](https://www.kali.org/releases/) |
| Rocky Linux | 8.4–8.10, 9.0–9.9, 10.0–10.3 | OSV | [Project](https://docs.rockylinux.org/releases/) |
| AlmaLinux | 8.3–8.10, 9.0–9.9, 10.0–10.3 | OSV | [Project](https://wiki.almalinux.org/release-notes/) |

Ranges include actually published stable intermediate versions, not beta or future releases. Debian and Ubuntu LTS point updates belong to their respective release series. See [Linux monitoring](linux-monitoring.md).
