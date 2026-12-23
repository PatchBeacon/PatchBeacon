# Automatischer Ubuntu-Server-26.04-Installer

[English](../en/ubuntu-installer.md)

Der Installer ist für eine frische, vertrauenswürdige Ubuntu-Server-26.04-LTS-Installation mit systemd vorgesehen. Er prüft installierte APT-Pakete und installiert nur fehlende Pakete. PostgreSQL 18 stammt aus den Ubuntu-Paketquellen; der Datenbankzugriff erfolgt lokal per Unix-Socket mit Peer-Authentifizierung. Python-Abhängigkeiten werden in einer eigenen virtuellen Umgebung installiert. Kein systemweites pip, kein zusätzliches APT-Fremdrepository, kein Container und kein Node-Build erforderlich.

## Installation

Skript herunterladen und vor der Ausführung als root prüfen:

```bash
curl -fL https://raw.githubusercontent.com/PatchBeacon/PatchBeacon/main/deploy/install-ubuntu-26.04.sh -o install-ubuntu-26.04.sh
less install-ubuntu-26.04.sh
sudo bash install-ubuntu-26.04.sh
```

Falls curl fehlt, zunächst sudo apt install curl ausführen oder das Skript im Browser herunterladen. Bei der Neuinstallation lädt der Installer main aus dem offiziellen Repository und prüft den ausgecheckten Commit. Mit --revision SHA kann ein konkreter geprüfter Commit festgelegt werden (40 oder 64 hexadezimale Kleinbuchstaben/Ziffern). Wiederholte Ausführung behält den vorhandenen Checkout; Release-Upgrades erfolgen nach der manuellen Anleitung.

Der Installer richtet den Dienstbenutzer patchbeacon ohne Login, PostgreSQL-Datenbank und -Rolle, venv, Konfigurationsverzeichnisse, Datenbanksicherung vor der Migration, Alembic-Schema, Apache-Frontend sowie systemd-Dienste und -Timer ein. HTTPS und API-Health werden vor Aktivierung der Timer geprüft. Der erste CSAF- und Linux-Feed-Import wird asynchron angefordert; die Datenverfügbarkeit hängt von den Anbietern ab. --no-initial-import überspringt das ausdrückliche Starten der Importe, aktiviert die Timer aber weiterhin.

## Erster Login

Standardmäßig lauscht HTTPS ausschließlich auf 127.0.0.1:8443. Vom Arbeitsplatz mit vorhandenem SSH-Zugang zum Collector:

```bash
ssh -N -L 8443:127.0.0.1:8443 DEIN_SSH_BENUTZER@SERVER_IP
```

https://localhost:8443/ öffnen und mit Admin und dem Initialpasswort Administrator anmelden (Groß-/Kleinschreibung beachten). Dies sind Webzugangsdaten, kein Ubuntu- oder SSH-Konto. Vor dem Vertrauen in das selbstsignierte Zertifikat den vom Installer ausgegebenen SHA-256-Fingerprint unabhängig prüfen. Das Initialpasswort muss vor der Nutzung anderer geschützter API-Funktionen geändert werden. Das neue Passwort benötigt mindestens zwölf Zeichen und muss vom Initialpasswort abweichen. Bestehende Konten und Passwörter werden bei Wiederholung nicht zurückgesetzt.

## Zugriff aus dem Management-Netz

Für späteren direkten Zugriff von Anfang an einen DNS-Namen oder eine IPv4-Adresse passend zum TLS-Zertifikat wählen. Beispiel für die Erstinstallation:

```bash
sudo bash install-ubuntu-26.04.sh --server-name patchbeacon.example.internal
```

Für den ersten Login über den SSH-Tunnel diesen Namen am Arbeitsplatz vorübergehend auf 127.0.0.1 auflösen und https://patchbeacon.example.internal:8443/ öffnen. Das generierte Zertifikat umfasst localhost, 127.0.0.1 und den gewählten Namen.

Nach der Passwortänderung mit denselben Optionen und dem ausdrücklich freigegebenen IPv4-Netz erneut ausführen:

```bash
sudo bash install-ubuntu-26.04.sh --server-name patchbeacon.example.internal --allow-cidr 192.168.10.0/24
```

Das tatsächliche Management-Netz einsetzen; mehrere --allow-cidr-Optionen sind möglich. Apache lehnt Zugriffe außerhalb dieser Netze ab (außer lokalen Zugriffen). Solange ein aktives Konto noch sein Initialpasswort ändern muss, verweigert der Installer die Netzwerkfreigabe. Firewall-Regeln werden nicht verändert. Eine eigene Apache-Instanz als patchbeacon-web.service verwendet ihre eigene Konfiguration und ihren eigenen Listener. System-Apache, dessen Sites, ports.conf und Firewall bleiben unverändert. Eine Wiederholung unterbricht kurzzeitig nur PatchBeacon selbst. Mit --port einen freien dedizierten Port wählen, Standard 8443. Ein vorhandenes vertrauenswürdiges Zertifikat über --tls-cert und --tls-key mit absoluten Pfaden angeben; es muss zum --server-name passen und dem System-CA-Speicher vertrauen. Die TLS-Prüfung wird niemals abgeschaltet. Bei Wiederholung dieselben Optionen angeben, sonst gilt erneut der lokale Zugriff.

## Pfade und Betrieb

| Pfad | Inhalt |
|---|---|
| /opt/patchbeacon | Anwendung und .venv |
| /etc/patchbeacon/config.toml | Geschützte Anwendungskonfiguration |
| /etc/patchbeacon/ssh | Lokal bereitgestellte SSH-Schlüsseldateien |
| /etc/patchbeacon/trusted-keys | Repository-Vertrauensschlüssel |
| /etc/patchbeacon/secrets | Lokale Repository-/Versandzugangsdaten |
| /var/www/patchbeacon | Ausschließlich statisches Frontend |
| /etc/patchbeacon/apache.conf | Dedizierte HTTPS-Konfiguration |
| /var/backups/patchbeacon | Root-geschützte Datenbanksicherungen vor Migrationen |

```bash
systemctl list-timers 'patchbeacon-*'
systemctl status patchbeacon-api.service patchbeacon-web.service
sudo tail -n 50 /var/log/patchbeacon-web/error.log
journalctl -u patchbeacon-sync -u patchbeacon-linux-sync -f
```

Der Installer erfindet keine SSH-Zugangsdaten zu Zielhosts, Repository-Schlüssel, Mail-Empfänger oder Webhook-Geheimnisse. Diese separat gemäß [Host-Verwaltung](managed-hosts.md), [Repository-Vertrauen](repository-trust.md) und [Benachrichtigungen](notifications.md) einrichten. Auf überwachten Zielhosts werden keine Pakete installiert.

## Grenzen

Dies ist ein Installer für die Entwicklungsvorschau, kein automatisches Release-Upgrade oder Deinstallationsprogramm. Fremde vorhandene Installationspfade, gleichnamige fremde Datenbankobjekte oder mehrere PostgreSQL-18-Cluster werden nicht automatisch übernommen. Bestehende Anwendungskonfiguration bleibt erhalten, muss aber auf die eingerichtete lokale Datenbank zeigen. Für externe Datenbanken die [manuelle Installation](installation.md) verwenden. Kein automatischer Rollback migrierter Daten. Bei Fehlern zuerst die ausgegebene Ursache prüfen. Sicherungen sammeln sich an; Aufbewahrung und Speicherplatz prüfen. Netzwerkzugriff auf Ubuntu-, GitHub- und Python-Paketquellen ist erforderlich. Der Installer-CI-Test nutzt einen echten Ubuntu-26.04-Runner mit nativem systemd, PostgreSQL und Apache.
