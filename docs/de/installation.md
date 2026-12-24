# Backend installieren

[English](../en/installation.md)

PatchBeacon befindet sich in einer frühen Entwicklungsphase und ist noch nicht produktionsreif. Voraussetzungen sind Python ab 3.11, PostgreSQL 18, GnuPG, OpenSSH-Client, Git mit Unterstützung für SHA-256-Repositorys, CA-Zertifikate und eine Linux-Distribution mit systemd. Installiere diese Komponenten über die Paketverwaltung der Distribution oder das offizielle PostgreSQL-Repository. Apache ist für das spätere Frontend vorgesehen.

## 1. Datenbank vorbereiten

Erstelle auf dem PostgreSQL-Server als Datenbankadministrator mit psql einen eigenen Benutzer und eine Datenbank:

```sql
CREATE ROLE patchbeacon LOGIN;
\password patchbeacon
CREATE DATABASE patchbeacon OWNER patchbeacon;
```

Vergib bei der Abfrage ein starkes Passwort. Bei externen Datenbanken sind pg_hba.conf, Firewall und vertrauenswürdige TLS-Zertifikate zu konfigurieren. Die Datenbank darf nicht öffentlich erreichbar sein.

## 2. Anwendung installieren

Führe die Befehle als root oder mit sudo aus. Der Anwendungscode soll root gehören, nicht dem Dienstbenutzer.

```bash
useradd --system --no-create-home --shell /sbin/nologin patchbeacon
git clone https://github.com/PatchBeacon/PatchBeacon.git /opt/patchbeacon
python3 -m venv /opt/patchbeacon/.venv
/opt/patchbeacon/.venv/bin/pip install /opt/patchbeacon/backend
install -d -m 0750 -o root -g patchbeacon /etc/patchbeacon
install -m 0640 -o root -g patchbeacon \
  /opt/patchbeacon/config/patchbeacon.example.toml /etc/patchbeacon/config.toml
```

Verwende den lokalen Pfad von nologin (meist /usr/sbin/nologin oder /sbin/nologin). Existiert der Benutzer bereits, überspringe dessen Erstellung.

Setze database.url in /etc/patchbeacon/config.toml auf eine gültige psycopg-Verbindungs-URL, beispielsweise:

```text
postgresql+psycopg://patchbeacon:ENCODED_PASSWORD@db.example.org:5432/patchbeacon?sslmode=verify-full
```

Sonderzeichen im Passwort müssen URL-kodiert werden. Verwende zur Umgebung passende TLS-Einstellungen. Alternativ kann PATCHBEACON_DATABASE_URL über die optionale systemd-Umgebungsdatei gesetzt werden; die TOML-Datei muss trotzdem existieren. Die systemd-Umgebungsdatei wird bei manuellen CLI- und Alembic-Befehlen nicht geladen. Verwende für die manuelle Einrichtung die geschützte TOML-Datenbank-URL oder setze die Umgebungsvariable separat. Zugangsdaten niemals ins Repository übernehmen. Beschränke den Dateizugriff auf root und den Dienstbenutzer.

## 3. Schema initialisieren und manuell testen

```bash
cd /opt/patchbeacon/backend
sudo -u patchbeacon /opt/patchbeacon/.venv/bin/alembic upgrade head
sudo -u patchbeacon /opt/patchbeacon/.venv/bin/python -m patchbeacon sync
```

Der Erstimport kann länger als 30 Minuten dauern. Weitere Läufe verwenden Änderungsmarker und HTTP-Cache-Validatoren. Standardmäßig sind höchstens fünf Anfragen pro Sekunde und öffentlichem Hostnamen vorgesehen; bei Bedarf kann csaf.requests_per_second in TOML angepasst werden. Bei HTTP 429 wird der Anbieter während der Sperrfrist des aktuellen Laufs zurückgestellt. Jede erfasste und akzeptierte Revision bleibt erhalten. Historische Revisionen, die nicht mehr vom Anbieter veröffentlicht werden, können nicht rekonstruiert werden.

## 4. Dienst aktivieren

```bash
install -m 0644 /opt/patchbeacon/deploy/systemd/patchbeacon-sync.* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now patchbeacon-sync.timer
systemctl start patchbeacon-sync.service
systemctl list-timers patchbeacon-sync.timer
journalctl -u patchbeacon-sync.service -f
```

Der Timer läuft jeweils zur Minute 00 und 30 mit einer kurzen zufälligen Verzögerung. Aktive Läufe überlappen sich nicht. Teilfehler führen zu einem Exitcode ungleich null und werden bei späteren Läufen erneut versucht. Importstatistiken befinden sich in sync_runs in PostgreSQL.

## Sicherheit und aktuelle Einschränkungen

Unterstützt werden öffentliche WHITE/CLEAR-Feeds sowie nicht gekennzeichnete öffentliche Verzeichnisse. Als nicht öffentlich gekennzeichnete Dokumente werden abgelehnt. Der Importer validiert offizielle JSON-Schemas sowie bei vertrauenswürdigen Providern unterstützte sichere Prüfsummen und OpenPGP. Derzeit werden Schlüssel anhand der HTTPS-Metadaten akzeptiert, nicht anhand unabhängig hinterlegter Fingerabdrücke. Anbieter können unterschiedliche Lizenzbedingungen haben. Noch nicht alle semantischen CSAF-Konformitätstests und Archivformate werden unterstützt. Beschränke nach Möglichkeit ausgehende Netzwerkverbindungen und überprüfe die Vertrauenswürdigkeit der Provider vor dem produktiven Einsatz.

Unit-Tests im Verzeichnis backend mit der virtuellen Umgebung ausführen:

```bash
/opt/patchbeacon/.venv/bin/python -m unittest discover -s tests -v
```

Der Persistenz-Integrationstest benötigt PATCHBEACON_TEST_DATABASE_URL mit einer separaten, migrierten PostgreSQL-Testdatenbank, niemals die Produktionsdatenbank.

## Bestehendes Backend aktualisieren

Stoppe den API-Dienst, falls aktiviert, und alle aktivierten PatchBeacon-Timer (einschließlich Host-Scan- und Notification-Timer) und lasse aktive Importe und Scans vor der Aktualisierung fertiglaufen. Sichere PostgreSQL und die geschützte Konfiguration. Lade den neuen Code, installiere das Backend erneut in der virtuellen Umgebung und führe alembic upgrade head als Dienstbenutzer mit der konfigurierten Datenbankverbindung aus. Die Migrationen 0004/0005 werten vorhandene Revisionen nachträglich aus und können bei großen Datenbanken länger dauern. Eine laufende Datenbank ist erforderlich. Aktiviere den Timer erst nach erfolgreicher Migration wieder. Starte weder einen alten Collector gegen das neue Schema noch einen neuen Collector vor Abschluss der Migration.

Für verwaltetes Monitoring nach Migration bis head die [Host-Verwaltung](managed-hosts.md) einrichten und patchbeacon-host-scan.timer aktivieren. Für RPM-Signaturprüfungen rpm/rpmkeys auf dem Collector installieren. Die Distributionsfeed-Timer separat gemäß [Linux-Monitoring](linux-monitoring.md) aktivieren.

Für optionale Benachrichtigungen die [Benachrichtigungen](notifications.md) konfigurieren und patchbeacon-notification.timer nach Migration 0011 aktivieren. Standardmäßig ist kein ausgehender Benachrichtigungskanal aktiviert.

Für die REST-API nach Migration 0012 die neuen Python-Abhängigkeiten installieren, ein lokales Administratorkonto anlegen und die [REST-API-Anleitung](rest-api.md) für den lokalen Uvicorn-Dienst und Apache-HTTPS-Proxy befolgen. Die installierte Host-Scan-Unit aktualisieren, damit das bisherige Gesamt-Timeout entfällt, und systemd neu laden.

Das native Apache-Frontend gemäß [Weboberfläche](web-interface.md) installieren. Nur den Ordner frontend veröffentlichen und patchbeacon-web.example.conf statt des reinen API-Proxy-Ausschnitts verwenden.

Für eine Neuinstallation auf Ubuntu Server 24.04 oder 26.04 steht der [automatische Installer](ubuntu-installer.md) zur Verfügung.
