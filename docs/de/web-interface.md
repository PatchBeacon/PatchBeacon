# PatchBeacon-Weboberfläche

[English](../en/web-interface.md)

Das native Webfrontend verwendet HTML, CSS und JavaScript-Module ohne Node-Build, CDN, Analytics oder externe Assets. Es nutzt die versionierte REST-API unter derselben Origin. Deutsch/Englisch sowie Hell-/Dunkelmodus lassen sich zur Laufzeit wechseln. Die Oberfläche ist eine Entwicklungsvorschau, keine Sicherheitszertifizierung für den Produktivbetrieb.

## Installation unter Apache

Backend installieren bzw. aktualisieren, Alembic bis head (mindestens Migration 0012) ausführen, erstes Administratorkonto anlegen und Uvicorn-systemd-Dienst gemäß [REST-API](rest-api.md) starten. Host-Timer und Herstellerfeeds aktivieren. Der Webserver selbst führt keine Scans aus.

Auf dem Collector ausschließlich den Ordner frontend veröffentlichen, nicht das Repository-Wurzelverzeichnis oder Konfigurationsordner. Bei Erstinstallation:

```bash
sudo install -d -m 0755 /var/www/patchbeacon
sudo cp -a /opt/patchbeacon/frontend/. /var/www/patchbeacon/
sudo chown -R root:root /var/www/patchbeacon
sudo find /var/www/patchbeacon -type d -exec chmod 0755 {} +
sudo find /var/www/patchbeacon -type f -exec chmod 0644 {} +
```

[patchbeacon-web.example.conf](../../deploy/apache/patchbeacon-web.example.conf) in einen bestehenden HTTPS-VirtualHost einbinden. Der Ausschnitt setzt Dokumentwurzel, Reverse Proxy, Request-Größenlimit und Sicherheitsheader. Den separaten API-Proxy-Ausschnitt nicht zusätzlich einbinden. mod_proxy, mod_proxy_http, mod_headers, mod_mime und TLS (mod_ssl) aktivieren. Ein vertrauenswürdiges TLS-Zertifikat administrativ bereitstellen und Zugriff auf das Management-Netz begrenzen. Modulaktivierung und Reload unterscheiden sich je Distribution. Beispiel Debian/Ubuntu:

```bash
sudo a2enmod ssl proxy proxy_http headers
sudo apache2ctl configtest
sudo systemctl reload apache2
```

Das Beispiel ist kein vollständiger TLS-VirtualHost: ServerName, Zertifikat, privater Schlüssel, Listener und Zugriffsbeschränkung im umgebenden Host konfigurieren. Die Oberfläche läuft im Wurzelpfad einer eigenen HTTPS-Origin, nicht unter einem beliebigen URL-Präfix. Uvicorn bleibt auf 127.0.0.1:8765 und wird nicht direkt im Netzwerk veröffentlicht. Beim Update Frontend und Backend gemeinsam aktualisieren; veraltete Assets nach Prüfung aus der dedizierten Dokumentwurzel entfernen.

## Oberfläche

- Übersicht: registrierte, aktive, laufende, vorgemerkte, fehlgeschlagene, unvollständig oder nie bewertete Hosts, verwundbare und ungeklärte Regelbefunde, letzte Ereignisse und Host-Status.
- Hosts: Liste, Hinzufügen, Bearbeiten, Aktivieren/Deaktivieren, Scan anfordern, Intervall und Timeout, SSH-Dateinamen und Repository-Richtlinie. Historie, Assessment, Paketliste und Repository-Ansicht beziehen sich auf gespeicherte Snapshots.
- CVE-Befunde: letzte gespeicherte Bewertung je verwaltetem Host, serverseitige Filterung nach Host/CVE/Status, Hersteller-Meldungen und CVE-Verlauf pro Host. Ältere Befunde bleiben in der Host-Ansicht verfügbar. Zähler beziehen sich auf Regelbefunde, nicht eindeutige CVEs.
- Paketquellen: erkannte interne, externe und nicht klassifizierte Quellen (nicht allein aus Domänenhinweisen abgeleitet), Live-Indexstatus, Paketkandidaten-Verifikation und Integritätsprüfung. Endpunktpfade und Zugangsdaten werden absichtlich nicht offengelegt. Administratoren sehen reduzierte Metadaten der Standardrichtlinie und können getrennte interne/externe TOML-Einträge zur lokalen Freigabe erstellen.
- Benachrichtigungen: Ereignis- und Zustellhistorie, Status, Versuche und Host-Filter; Administratoransicht konfigurierter Kanalmetadaten und Vorlagen für TLS-SMTP und signierte HTTPS-Webhooks.
- Benutzer & Rollen: Administratoren können Konten anlegen, Rollen ändern, aktivieren/deaktivieren und Passwörter zurücksetzen. Audit-Protokoll. Alle Benutzer können ihr eigenes Passwort ändern und sich abmelden.

Admin-/Operator-/Viewer-Rechte werden durch die API geprüft, nicht nur durch die Sichtbarkeit der Navigation. Operatoren können Scans aktiver Hosts einplanen; Viewer haben Leserechte außer eigener Sitzungs-/Passwortverwaltung. Rollen bleiben instanzweit. Scan-Anforderungen liefern HTTP 202 und werden asynchron vom vorhandenen Timer/Worker-Pool abgearbeitet. Mit Aktualisieren aktuelle Beobachtungen abrufen.

Bei Schlüsselanmeldung müssen SSH-Schlüssel und known_hosts lokal unter /etc/patchbeacon/ssh bereitgestellt sein. Alternativ ist Passwortanmeldung mit unabhängig verifiziertem SHA256-Host-Fingerabdruck möglich; keine SSH-Dateien erforderlich. Passwörter werden verschlüsselt gespeichert und nicht angezeigt. Siehe [Host-Verwaltung](managed-hosts.md). optionale Host-Richtlinien unter /etc/patchbeacon/repository-policies. Nur den Dateinamen eingeben, keinen Pfad. CLI-Hosts mit Dateien außerhalb dieser Verzeichnisse können erst nach administrativer Migration der Konfiguration im Browser bearbeitet werden. Dateien werden nicht hochgeladen oder zurückgegeben.

Repository- und Notification-Formulare erzeugen TOML-Einträge, aktivieren oder überschreiben aber keine Richtlinien. Repository-Fingerprint unabhängig verifizieren, öffentlichen Schlüssel installieren und Eintrag in /etc/patchbeacon/repository-trust.toml (oder Host-Richtlinie) übernehmen. Benachrichtigungsempfänger prüfen und Kanal in /etc/patchbeacon/notifications.toml übernehmen. Siehe [Repository-Vertrauen](repository-trust.md) und [Benachrichtigungen](notifications.md). Zugangsdaten verbleiben in geschützten lokalen Dateien. Die Vorlagen enthalten optionale mTLS-Dateien, Host-Geltungsbereich und Pacman-Datenbanknamen; weitere erweiterte Optionen lokal in TOML konfigurieren.

## Sicherheit und Tests

Bearer-Tokens bleiben ausschließlich im JavaScript-Arbeitsspeicher und werden nicht in localStorage, sessionStorage, Cookies oder URLs gespeichert. Neuladen erfordert erneute Anmeldung; nur Sprach- und Designeinstellung bleiben erhalten. Nicht widerrufene Tokens laufen gemäß Backend-Sitzungsrichtlinie ab. Abmelden widerruft das aktive Token. CORS ist nicht aktiviert. Remote-Evidenz wird als Text und nicht als ausführbarer HTML-Code dargestellt. Apache erzwingt Same-Origin-CSP, nosniff, Framing-Schutz, no-referrer und no-store. Diese Header nicht für externe Skripte lockern. TLS und Zugriffsgrenzen sind administrative Aufgaben. Kein unabhängiges Security-Audit.

Der CI-Frontend-Smoke-Test verwendet eine isolierte PostgreSQL-18-Datenbank, natives Ubuntu-SSH-Inventar, echten Uvicorn, Apache-HTTPS und Chromium. Der Browser-Test deckt Rollen-Navigation, Host-Registrierung und -Bearbeitung, Scan-Anforderung, CVE-Filter, bösartigen Evidenztext, interne Repository-Vorlage, Benutzeranlage, Sprachwechsel und mobiles Layout ab. Erfolgreiche Browser-Tests laden Screenshots mit synthetischen Testdaten als Workflow-Artefakt patchbeacon-web-preview hoch (sieben Tage Aufbewahrung). Das CI-Zertifikat ist selbstsigniert und wird ausschließlich vom Testclient toleriert; TLS-Prüfung in echten Installationen niemals abschalten.

Grenzen: keine direkte grafische Vertrauensschlüssel-Übernahme oder Aktivierung von Repository-/Notification-Richtlinien, keine Host-spezifischen ACLs, SSO oder MFA, keine automatische Live-Aktualisierung, keine Zertifizierung produktiver Apache-Installationen. Unbekannte oder fehlende Befunde sind kein Behebungsnachweis.

## CVE-Katalog

`GET /api/v1/cves?since=2026-01-01&limit=50&offset=0` liefert hostunabhängig eindeutige CVE-IDs aus importierten CSAF-Revisionen und aktuellen Linux-Regeln. Optionale Parameter: `since` (ISO-Datum, einschließlich, UTC), `cve` (exakte ID), `include_undated=true` (auch CVEs ohne Datum trotz Filter), `limit` (1–500), `offset`. Ohne Datum werden alle bekannten IDs gelistet. `items`, `total`, `has_more`, `limit`, `offset` werden zurückgegeben; bei leerer Seite nach Offset kann total null sein. Veröffentlichung der Schwachstelle (`release_date`) hat Vorrang; frühestes bekanntes Herstellerveröffentlichungsdatum (`advisory_date`) ist nur ausdrücklich markierter Ersatzwert. `effective_date` und `date_kind` zeigen die Filterbasis. CVE-Jahreszahlen, Importzeitpunkte und Änderungsdaten werden nicht als Veröffentlichungsdatum interpretiert. OSV-Veröffentlichungsdaten werden bei neuen Feed-Importen zusätzlich gespeichert; vorhandene Regeln ohne diese Angabe können bis zum nächsten geänderten Feedstand undatiert bleiben. Der Katalog ist kein vollständiges weltweites CVE-Register. Alle angemeldeten Rollen dürfen ihn lesen.

## Scan-Diagnose und Originalquellen

Die Host-Liste und Scan-Historie zeigen bei PARTIAL konkrete Ursachen aus der gespeicherten Bewertung: fehlender/veralteter Feed, fehlende Release-Regeln, ungeklärte Regelbefunde mit Anzahl und Grund, fehlende Paketquellen-Erfassung oder fehlgeschlagene Live-Indexprüfung mit Repository-ID. Ältere Bewertungen werden aus den verfügbaren gespeicherten Daten erklärt; fehlende historische Details werden ausdrücklich gekennzeichnet. Die API liefert `partial_reasons` bei Hosts und Scan-Historie. `GET /api/v1/cves/{cve}/links` liefert Links zu importierten CERT-Bund-Meldungen (Portal, sofern eindeutig ableitbar, sonst CSAF-JSON) und Distributions-CVE-Seiten bzw. Errata aus aktuellen Regeln. Externe Links sind keine Betroffenheitsnachweise.

Offizielle Ubuntu-Ländermirrors nach dem Schema `<cc>.archive.ubuntu.com/ubuntu` werden automatisch erkannt (einschließlich `de.archive.ubuntu.com`). PatchBeacon ruft den jeweiligen Mirror über HTTPS ab und prüft unverändert die gepinnte Ubuntu-Archivsignatur, Release-Identität, Aktualität und SHA256-Prüfsummen. Eine fehlende HTTPS-Verbindung oder ungültige Signatur bleibt ein Prüfungsfehler; es erfolgt kein stiller Rückfall auf HTTP oder einen anderen Mirror. Die APT-Konfiguration des Zielhosts wird nicht verändert.

Der Hersteller-Versionsabgleich zeigt `FIX_NEEDED` (installierte Version unter Fixgrenze der passenden Regel), `FIX_MET` oder `VERSION_UNDETERMINED` separat von der bestätigten Betroffenheit. Host- und Flottenansichten priorisieren fehlende Fixes und lassen sich mit `version_match=FIX_NEEDED` filtern. Eine fehlende Herkunfts-/Stream-Bestätigung bleibt UNKNOWN; der Versionsabgleich löst diese nicht auf. Die Hostbewertung zählt unterschiedliche CVEs und Pakete mit fehlendem Fix sowie Pakete mit beobachteten neueren Kandidaten. Ältere Bewertungen benötigen einen erneuten Scan. Für Ubuntu wird das Canonical-TAR-Archiv gestreamt und mit getrennten Limits (1 Mio. Mitglieder, 32 GiB deklarierte entpackte Inhalte, 128 MiB je Mitglied) verarbeitet; ZIP-Limits bleiben unverändert. Bei einem Limitfehler werden Typ und tatsächliche Größe/Anzahl protokolliert.

Die Host- und Flotten-CVE-Ansichten verwenden standardmäßig `finding_view=open`. Erreichte Fixversionen sowie bestätigte behobene/nicht betroffene Beobachtungen werden ausgeblendet, widersprechende positive Befunde bleiben sichtbar. Auswahl: offen, Handlungsbedarf, ungeklärt, behoben oder alle. Filter wirken pro Paketregel vor Pagination, ohne historische Daten zu ändern. Nicht vergleichbare Versionsbefunde enthalten ab dem nächsten Scan `version_match_reason`; eine fehlende verwendbare Fixversion darf nicht mit Nichtbetroffenheit verwechselt werden. Für bestehende API-Clients bleibt ohne `finding_view` die vollständige Ausgabe erhalten.

## Manuelle Repository-Vertrauensentscheidung

Unter Hosts > Paketquellen gelten alle beobachteten Quellen standardmäßig als Vertrauenswürdig für Cache-Versionsnachweise. Ein Administrator kann identifizierbare Quellen auf Nicht vertrauenswürdig setzen oder erneut zulassen. Es wird kein Schlüssel benötigt. Bestehende Ablehnungen bleiben erhalten. Die API akzeptiert weiterhin automatic zum Zurücksetzen auf den neuen vertrauenswürdigen Standard. Entscheidungen gelten nur für denselben Host, dieselbe Distribution/Release und dieselbe beobachtete Repository-Konfiguration (inklusive Endpoint-Pfadkennung), werden in PostgreSQL gespeichert und protokolliert. Nur das neueste Inventar eines registrierten Hosts ist bearbeitbar. Akzeptierte Cache-Kandidaten erhalten einen getrennten Evidenzstatus; abgelehnte Quellen werden beim nächsten Scan aus Fix- und Update-Empfehlungen ausgeschlossen. Die Einstellung ändert weder APT/DNF/Pacman noch die kryptografischen Prüfvoraussetzungen und bestätigt keine installierte Paketherkunft. Alte Scanbewertungen werden nicht umgeschrieben; die Paketquellenansicht zeigt die aktuell passende Entscheidung. Herstellerdomains werden unabhängig vom Live-Status als Distributionsquellen angezeigt. Unbekannte Mirrors bleiben ohne eindeutige Zuordnung unklassifiziert.

## Detaillierte Herstellerstatus

Die Ubuntu-OSV-Synchronisation lädt zusätzlich Canonicals offiziellen VEX-Feed (`vex-ubuntu`) für benötigte Host-Releases. Eine VEX-Aussage ergänzt eine OSV-Regel ohne Fixgrenze nur bei exakt passender CVE, Quellpaketversion, Release und Herstellerkanal und aktuellen Feeds. Widersprüche oder fehlende passende VEX-Daten werden nicht erraten. Neue Filter: Hersteller prüft, Kein Fix verfügbar, Fix zurückgestellt, Fix in Arbeit, Kein Fix geplant und Herstellerstatus unklar. Behobene Versionsbefunde bleiben standardmäßig ausgeblendet. Debian und Arch können auch aus expliziten Betroffenheitsregeln ohne Fixgrenze einen bedingten Kein-Fix-Befund ableiten. Die bestätigte Host-Betroffenheit bleibt separat; keine automatische Herkunftsbestätigung. Passende VEX-Statusregeln und Snapshot-Metadaten werden gespeichert; vollständige Originalarchive sind gemäß Speicherstrategie optional. Der allgemeine CVE-Katalog kann zusätzliche Quellregeln zählen. Alte Bewertungen bleiben unverändert, ein neuer Scan nach Feed-Synchronisation ist erforderlich.

## Ubuntu-Pro-Fixkanäle

Hersteller-Fixversionen werden anhand der vorhandenen OSV-Ecosystem-/PURL-Angaben (z. B. `Ubuntu:Pro:26.04:LTS|distro=esm-apps/resolute`) und ergänzend am ESM-Versionssuffix als Ubuntu Pro, ESM Apps, ESM Infra, FIPS oder Echtzeitkernel gekennzeichnet. Bei fehlender Version wird unterschieden zwischen „Fix erfordert Ubuntu Pro“ und „Fix fehlt – Ubuntu Pro“ (passender Kandidat in einem aktivierten, nicht abgelehnten ESM-Kanal beobachtet). Der konkrete Fixkanal steht direkt bei der Fixversion. Die ESM-Kandidatenprüfung verwendet die bekannten Canonical-Endpoint-Pfadkennungen und release-spezifischen Suites; fremde/unklare Mirrors, FIPS- und Realtime-Kandidaten bleiben ungeklärt. Eine höhere normale Versionsnummer belegt keinen Pro-Fix. Exakte Hersteller-Fixversion oder höhere ESM-Revision derselben Versionsserie bleibt ein bedingter Versionsnachweis. Ein anderer Fixkanal kann einen eigenen Befund haben. Kein Abonnementstatus, keine Zugangsberechtigung und keine Installierbarkeit werden bewiesen; keine Pro-Anmeldedaten werden gelesen. Hostscan nach Update erforderlich, vorhandene Regelarchive können weiter verwendet werden.

Canonical kennzeichnet laufende Fixarbeiten auch mit „being actively worked on“. Dieser Status wird als `FIX_IN_PROGRESS` importiert. Zusätzlich kann eine exakt zum offenen OSV-Referenz-PURL passende VEX-WIP-Aussage für dasselbe Quellpaket, Release, CVE und denselben Kanal als Hersteller-Workflow angezeigt werden, wenn die installierte Version abweicht. Die Anzeige erklärt ausdrücklich, dass die installierte Version nicht damit bewertet ist; Fixverfügbarkeit und Betroffenheit werden nicht behauptet. Migration 0018 markiert ausschließlich den VEX-Regelbestand als veraltet und erzwingt die erneute Projektion bei der nächsten Synchronisation. Historische Daten bleiben unverändert.

Bei offenen Ubuntu-OSV-Regeln wird der Herstellerstatus aus der passenden VEX-Referenz auch bei abweichender installierter Quellpaketversion angezeigt (Needs evaluation, Work in progress, zurückgestellt, kein Fix, kein Fix geplant). Die exakte installierte Version hat Vorrang. CVE, Quellpaket, Release und Kanal müssen übereinstimmen. Fehlender/veralteter VEX-Feed und fehlende passende Aussage werden getrennt begründet. Für VEX gilt ein eigenes Entpacklimit von 128 GiB (OSV unverändert 32 GiB); die Archive werden gestreamt, nicht auf Festplatte entpackt. Fortschritt wird alle 8 GiB protokolliert. Der komprimierte Download sowie Einzeldatei- und Eintragsgrenzen bleiben beschränkt.

Die Hostliste, das Dashboard und die aktuelle Scan-Historie aktualisieren sichtbare vorgemerkte oder laufende Scans alle fünf Sekunden. Offene Dialoge, fokussierte Bedienelemente, Hintergrund-Tabs und laufende Anfragen werden nicht unterbrochen. Blockiert die Speicherplatz-Vorprüfung einen vorgemerkten Scan, wird der Auftrag als fehlgeschlagener Scan mit Fehlercode und Phase gespeichert; die normale Wiederholungsplanung bleibt aktiv.
