# Automatische Installer für Ubuntu Server 24.04 und 26.04

[English](../en/ubuntu-installer.md)

Der Installer ist für eine frische, vertrauenswürdige Ubuntu-Server-24.04- oder 26.04-LTS-Installation mit systemd vorgesehen. Er prüft installierte APT-Pakete und installiert nur fehlende Pakete. Ubuntu 26.04 bezieht PostgreSQL 18 aus den Ubuntu-Paketquellen. Ubuntu 24.04 (Noble) liefert PostgreSQL 16; der Installer prüft zunächst, ob PostgreSQL 18 bereits installiert oder über vorhandene Quellen verfügbar ist. Nur wenn dies nicht der Fall ist, richtet er auf amd64, arm64 oder ppc64el die offizielle PostgreSQL-Paketquelle noble-pgdg ein, prüft den veröffentlichten primären Signaturschlüssel-Fingerabdruck, bindet den Schlüssel per Signed-By an die Quelle und bevorzugt per APT-Pinning Ubuntu-Pakete für sonstige Abhängigkeiten. Bestehende Paketquellen werden nicht überschrieben; PostgreSQL-16-Cluster werden weder migriert noch gelöscht. Der Datenbankzugriff erfolgt lokal per Unix-Socket mit Peer-Authentifizierung. Neue PatchBeacon-Datenbanken werden ausdrücklich mit UTF-8 angelegt, unabhängig von der Standardkodierung des PostgreSQL-Clusters. Eine vorhandene PatchBeacon-Datenbank mit abweichender Kodierung wird abgelehnt statt automatisch konvertiert. Python-Abhängigkeiten werden in einer eigenen virtuellen Umgebung installiert. Kein systemweites pip, kein Container und kein Node-Build erforderlich. Die zusätzliche offizielle PGDG-Quelle wird nur auf 24.04 benötigt, falls vorhandene Quellen PostgreSQL 18 nicht bereitstellen.

## Installation

Passendes Skript für die installierte Ubuntu-Version herunterladen und vor der Ausführung als root prüfen. Für 24.04:

```bash
curl -fL https://raw.githubusercontent.com/PatchBeacon/PatchBeacon/main/deploy/install-ubuntu-24.04.sh -o install-ubuntu-24.04.sh
less install-ubuntu-24.04.sh
sudo bash install-ubuntu-24.04.sh
```

Für 26.04:

```bash
curl -fL https://raw.githubusercontent.com/PatchBeacon/PatchBeacon/main/deploy/install-ubuntu-26.04.sh -o install-ubuntu-26.04.sh
less install-ubuntu-26.04.sh
sudo bash install-ubuntu-26.04.sh
```

Falls curl fehlt, zunächst sudo apt install curl ausführen oder das Skript im Browser herunterladen. Bei der Neuinstallation lädt der Installer main aus dem offiziellen Repository und prüft den ausgecheckten Commit. Mit --revision SHA kann ein konkreter geprüfter Commit festgelegt werden (40 oder 64 hexadezimale Kleinbuchstaben/Ziffern). Wiederholte Ausführung behält den vorhandenen Checkout; Release-Upgrades erfolgen nach der manuellen Anleitung.

Der Installer richtet den Dienstbenutzer patchbeacon ohne Login, PostgreSQL-Datenbank und -Rolle, venv, Konfigurationsverzeichnisse, Datenbanksicherung vor der Migration, Alembic-Schema, Apache-Frontend sowie systemd-Dienste und -Timer ein. Webserver und API-Proxy werden vor Aktivierung der Timer geprüft. Der erste CSAF- und Linux-Feed-Import wird asynchron angefordert; die Datenverfügbarkeit hängt von den Anbietern ab. --no-initial-import überspringt das ausdrückliche Starten der Importe, aktiviert die Timer aber weiterhin.

## Erster Login und Netzwerkzugriff

Standardmäßig lauscht Apache per HTTP auf allen IPv4-Interfaces (0.0.0.0:8080). Die API bleibt auf 127.0.0.1:8765 beschränkt. Der Installer ermittelt die direkt angeschlossenen privaten IPv4-Netze (RFC 1918) und erlaubt diese sowie lokale Zugriffe in Apache. Die bevorzugte private Adresse wird als URL ausgegeben. Kein TLS-Zertifikat wird automatisch erzeugt oder aktiviert.

Öffne die ausgegebene HTTP-URL im Browser, z. B. http://192.168.2.200:8080/. Melde dich mit Admin und dem Initialpasswort Administrator an (Groß-/Kleinschreibung beachten). Der Passwortwechsel ist vor anderen geschützten API-Funktionen verpflichtend. Bestehende Konten und Passwörter werden nicht zurückgesetzt.

**Sicherheit:** HTTP überträgt Passwörter und Sitzungstoken unverschlüsselt. Nur in einem vertrauenswürdigen, isolierten Management-Netz verwenden; keine Portweiterleitung aus dem Internet. TLS vor dem Produktiveinsatz manuell konfigurieren. Das öffentlich bekannte Initialpasswort sofort ändern.

## Optionale Netzwerkeinstellungen und TLS

- `--local-only`: ausschließlich Loopback, Zugriff per SSH-Tunnel.
- `--bind-address IPv4`: optional nur eine ausgewählte lokale private IPv4-Adresse und Loopback.
- `--allow-cidr IPv4/CIDR`: die automatisch erkannten Netze durch explizite Management-Netze ersetzen; mehrfach möglich. Solange das Initialpasswort aktiv ist, sind ausschließlich Teilnetze direkt angeschlossener privater Netze zulässig.
- `--server-name NAME`: einen DNS-Namen oder eine IPv4-Adresse als Servernamen und URL vorgeben.
- `--port PORT`: dedizierter Webport, Standard HTTP 8080 bzw. HTTPS 8443. Port 80 kann ausdrücklich gewählt werden, falls er frei ist; andere Apache-Sites werden nicht gestoppt.
- `--tls-cert FILE --tls-key FILE`: HTTPS ausdrücklich aktivieren. Vorhandenes Zertifikat und passenden Schlüssel selbst bereitstellen; der Server muss der Zertifikatskette vertrauen. Der Zertifikatsname muss zum Servernamen passen. Bei späteren Installer-Läufen diese Optionen erneut angeben, um TLS beizubehalten.

Beispiel für optionale TLS-Aktivierung mit eigenen Zertifikaten:

```bash
sudo bash install-ubuntu-26.04.sh --server-name patchbeacon.example.org \
  --tls-cert /etc/ssl/certs/patchbeacon.crt --tls-key /etc/ssl/private/patchbeacon.key
```

Die Firewall wird nicht automatisch geändert. Bei aktivem UFW kann der Administrator beispielsweise `sudo ufw allow from 192.168.2.0/24 to any port 8080 proto tcp` für das eigene Netz ausführen. Die separate Apache-Instanz ändert keine anderen Apache-Sites. Ein erneuter Installer-Lauf passt Listener und ACL an die aktuellen Adressen an, ohne Daten oder Benutzerpasswörter zu löschen. Alte Zertifikate bleiben unberührt. Die aktive Konfiguration steht in /etc/patchbeacon/apache.conf. Der lokale HTTP-/HTTPS-Test prüft zunächst Loopback und API-Proxy; ein zusätzlicher Test der LAN-Adresse meldet Netzwerkfehler getrennt, ohne einen lokal funktionierenden Dienst zurückzusetzen. Bei DHCP-Adressänderungen den Installer erneut ausführen, um ACL und ausgegebene URL zu aktualisieren. IPv6-Zugriff ist in dieser Konfiguration nicht aktiviert.

## Pfade und Betrieb

| Pfad | Inhalt |
|---|---|
| /opt/patchbeacon | Anwendung und .venv |
| /etc/patchbeacon/config.toml | Geschützte Anwendungskonfiguration |
| /etc/patchbeacon/ssh | Lokal bereitgestellte SSH-Schlüsseldateien |
| /etc/patchbeacon/trusted-keys | Repository-Vertrauensschlüssel |
| /etc/patchbeacon/secrets | Lokale Repository-/Versandzugangsdaten |
| /var/www/patchbeacon | Ausschließlich statisches Frontend |
| /etc/patchbeacon/apache.conf | Dedizierte Webserver-Konfiguration |
| /var/backups/patchbeacon | Root-geschützte Datenbanksicherungen vor Migrationen |

```bash
systemctl list-timers 'patchbeacon-*'
systemctl status patchbeacon-api.service patchbeacon-web.service
sudo tail -n 50 /var/log/patchbeacon-web/error.log
journalctl -u patchbeacon-sync -u patchbeacon-linux-sync -u patchbeacon-osv-sync -f
```

Der Installer erfindet keine SSH-Zugangsdaten zu Zielhosts, Repository-Schlüssel, Mail-Empfänger oder Webhook-Geheimnisse. Diese separat gemäß [Host-Verwaltung](managed-hosts.md), [Repository-Vertrauen](repository-trust.md) und [Benachrichtigungen](notifications.md) einrichten. Auf überwachten Zielhosts werden keine Pakete installiert.

## Grenzen

Dies ist ein Installer für die Entwicklungsvorschau, kein automatisches Release-Upgrade oder Deinstallationsprogramm. Fremde vorhandene Installationspfade, gleichnamige fremde Datenbankobjekte oder mehrere PostgreSQL-18-Cluster werden nicht automatisch übernommen. Bestehende Anwendungskonfiguration bleibt erhalten, muss aber auf die eingerichtete lokale Datenbank zeigen. Für externe Datenbanken die [manuelle Installation](installation.md) verwenden. Kein automatischer Rollback migrierter Daten. Bei Fehlern zuerst die ausgegebene Ursache prüfen. Sicherungen sammeln sich an; Aufbewahrung und Speicherplatz prüfen. Netzwerkzugriff auf Ubuntu-, GitHub- und Python-Paketquellen ist erforderlich. Die Installer-CI umfasst Ubuntu 24.04 und 26.04 mit nativem systemd, PostgreSQL und Apache. In sämtlichen Beispielen jeweils das zur Betriebssystemversion passende Skript verwenden. Der 24.04-Installer belässt bestehende PostgreSQL-Cluster und manuell konfigurierte APT-Quellen; gemeinsam verwendete PostgreSQL-Bibliotheken und Cluster-Verwaltungspakete müssen gegebenenfalls auf kompatible Versionen aktualisiert werden. Weitere Informationen in der [offiziellen PostgreSQL-APT-Anleitung](https://www.postgresql.org/download/linux/ubuntu/).

## Bereits vorhandenes Dienstkonto

Falls vor einer Neuinstallation bereits ein ausschließlich für PatchBeacon vorgesehenes, unbenutztes lokales Dienstkonto oder eine gleichnamige Gruppe existiert, kann dieses mit `--reuse-service-account` ausdrücklich übernommen werden. Beispiel: `sudo bash install-ubuntu-26.04.sh --reuse-service-account` (für 24.04 das entsprechende Skript verwenden). Das Konto muss ein gesperrtes Systemkonto ohne Login-Shell, laufende Prozesse oder zusätzliche Gruppen sein; die Gruppe darf nicht mit anderen Konten geteilt werden. Der Installer ändert keine bestehenden Kontodaten. Vorhandene nicht verwaltete Anwendungsverzeichnisse und Datenbankobjekte werden weiterhin nicht übernommen.

Der separate Timer `patchbeacon-osv-sync.timer` importiert alle konfigurierten OSV-Distributionsarchive (Ubuntu, RHEL, Rocky, AlmaLinux, openSUSE, SLES) alle 30 Minuten, unabhängig vom Debian-/Arch-Import. Er wird beim Installer-Lauf aktiviert und außer bei `--no-initial-import` sofort gestartet. Der Erstimport kann länger dauern; ein erfolgreich gestarteter Timer garantiert noch keine vollständige Abdeckung. Fedora-Updateinfo wird weiterhin separat mit `sync-fedora` importiert.

Der Ubuntu-OSV-Import verwendet das komprimierte Originalarchiv von Canonical (`https://security-metadata.canonical.com/osv/osv-all.tar.xz`). ZIP-Archive anderer Distributionen bleiben unterstützt. Archivdownloads sind auf 512 MiB, entpackte Inhalte auf 12 GiB und einzelne Einträge auf 64 MiB begrenzt; die Verarbeitung extrahiert keine Dateien ins Dateisystem. Der Dienst benötigt ausreichend RAM und Datenbank-Speicher. Bei Fehlern protokolliert er sichere Ursachen wie Größenlimit, ungültiges Archiv oder HTTP-Status. Vorhandene importierte Regeln bleiben bei einem fehlgeschlagenen Import erhalten.

Für Datenbankwartung kann der Installer mit `--pause-monitoring` ausgeführt werden. Er aktualisiert Backend, Migrationen und Webfrontend, lässt jedoch alle PatchBeacon-Monitoring-Timer deaktiviert und startet keine Erstimporte. Nach Abschluss der Wartung die Timer ausdrücklich wieder aktivieren. Vor einer großen Bereinigung den API-Dienst zusätzlich stoppen. Siehe Host-Verwaltung für `prune-linux-rules`.

Der Installer erzeugt Datenbankbackups nur noch vor tatsächlichen Schemaänderungen an nichtleeren Datenbanken. Er prüft konservativ den freien Speicher für Backup und 5 GiB Reserve. Bereits vorhandene Sicherungen werden nicht automatisch gelöscht. Python-Paketinstallationen verwenden keinen persistenten pip-Downloadcache.
