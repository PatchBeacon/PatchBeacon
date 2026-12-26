# Zentrale Host-Verwaltung und Befundhistorie

[English](../en/managed-hosts.md)

Voraussetzung sind Migration 0012 und das aktuelle Backend. Host-IDs sind stabile logische Identitäten. Für einen anderen Rechner eine neue ID verwenden; eine ausdrückliche Konfigurationsänderung behält die Historie.

## SSH-Passwort als Alternative

Ab Migration 0014 kann im Webfrontend pro Host zwischen SSH-Schlüssel und Passwort gewählt werden. Bei Passwortanmeldung sind keine Schlüsseldatei und keine known_hosts-Datei erforderlich. Stattdessen den SHA256-Fingerabdruck des SSH-Hostschlüssels unabhängig verifizieren (z. B. auf dem Zielserver `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). Die Abruffunktion liefert nur eine ungeprüfte Beobachtung; erst nach unabhängigem Vergleich in das Fingerabdruckfeld übertragen. Bei Abweichung wird vor jeder Passwortübermittlung abgebrochen. Der Zielserver muss SSH-Passwortanmeldung für das nicht privilegierte Konto erlauben. Keyboard-interactive/MFA wird nicht unterstützt.

Das SSH-Passwort wird mit Fernet authentifiziert verschlüsselt in PostgreSQL gespeichert. Den Installationsschlüssel `/etc/patchbeacon/secrets/ssh-password.key` getrennt von Datenbank-Dumps sichern; Verlust macht gespeicherte Passwörter unbrauchbar. Der Installer erzeugt ihn nur, wenn noch keine verschlüsselten Passwörter existieren. Bei manueller Installation als root einmalig mit `umask 077; python3 -c 'import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())'` erzeugen und sicher als root:patchbeacon, Modus 0640 ablegen (bestehende Datei niemals überschreiben). Passwort und Schlüssel werden nicht über die API zurückgegeben. Beim Bearbeiten eines Passwort-Hosts kann das Passwort bei unverändertem Hostnamen, Port, Benutzer und Fingerabdruck leer bleiben; sonst ist die erneute Eingabe erforderlich. HTTP überträgt Web-Zugangsdaten unverschlüsselt; für produktive Passwortverwaltung HTTPS einrichten. Die CLI unterstützt weiterhin die Schlüsselanmeldung.

## Host registrieren

Auf dem Zielsystem einen eigenen SSH-Benutzer ohne Root-Rechte anlegen, nur die für Paketabfragen nötigen Leserechte gewähren und den öffentlichen Schlüssel des Collectors in authorized_keys hinterlegen. Den SSH-Host-Key unabhängig prüfen, bevor er in known_hosts eingetragen wird. Kein Root-Konto, keine Passwortanmeldung, kein Agent-Forwarding und keine automatische Host-Key-Akzeptanz.

Auf dem Collector den privaten SSH-Schlüssel mit Modus 0600 und Eigentümer patchbeacon ablegen. Die vertrauenswürdige known_hosts-Datei muss für patchbeacon lesbar sein. Absolute Pfade unter /etc/patchbeacon/ssh verwenden (nicht /home, da der systemd-Dienst diesen Bereich schützt). In der Datenbank stehen lokale Pfade, keine Schlüsselbytes. Schreibzugriff auf Host-Konfiguration, Schlüssel und Richtlinien ausschließlich vertrauenswürdigen Administratoren gewähren. Die CLI ist eine administrative Schnittstelle, keine uneingeschränkte API.

```bash
sudo -u patchbeacon /opt/patchbeacon/.venv/bin/python -m patchbeacon host-add \
  --host-key server-01 --host server01.example.internal --user monitor \
  --identity-file /etc/patchbeacon/ssh/server-01.key \
  --known-hosts /etc/patchbeacon/ssh/known_hosts \
  --interval-minutes 30
```

Standard-Port 22, Standardintervall 30 Minuten (zulässig: 5–10080). Neue Hosts sind sofort fällig. Optionale Flags: --port, --timeout-seconds, --cache-only, --live-policy (absoluter lokaler Richtlinienpfad), --verify-installed LIMIT (1–1000) und --upstream-release (explizite unterstützte Debian-Referenz für Kali). Live-Prüfung ist standardmäßig aktiv und nutzt die freigegebenen Vertrauensrichtlinien. Die Integritätsprüfung installierter Dateien ist optional. Siehe [Repository-Vertrauen](repository-trust.md).

Zum Ersetzen der Einstellungen host-add mit --replace und der vollständigen gewünschten Konfiguration wiederholen. Nicht gesetzte optionale Felder kehren zu ihren Standardwerten zurück. Der Aktivierungsstatus bleibt erhalten. Dieselbe Host-ID nur für denselben logischen Rechner verwenden.

## Scans durchführen

Die folgenden Beispiele sind Unterbefehle derselben installierten Python-CLI mit konfigurierter Datenbankverbindung und Dienstidentität.

```text
host-list
scan-managed --host-key server-01
scan-managed --limit 100 --workers 4
host-disable --host-key server-01
host-enable --host-key server-01
```

Ein ausdrücklich angeforderter manueller Scan kann auch einen deaktivierten Host scannen. Nur der automatische Scheduler berücksichtigt den Aktivierungsstatus. Bei Reaktivierung wird der Host sofort fällig. Der bisherige Ad-hoc-Befehl scan-host bleibt verfügbar und verwendet die Scheduler-Sperre nicht.

Nach der Datenbankmigration den neuen Timer installieren und aktivieren:

```bash
sudo install -m 0644 /opt/patchbeacon/deploy/systemd/patchbeacon-host-scan.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now patchbeacon-host-scan.timer
sudo systemctl list-timers patchbeacon-host-scan.timer
sudo journalctl -u patchbeacon-host-scan.service
```

Der Timer prüft jede Minute. Pro Lauf werden standardmäßig bis zu 100 fällige Hosts nach Fälligkeit mit vier parallelen SSH-Workern abgearbeitet. In config.toml unter [scheduler] workers = 4 (1–8) und batch_size = 100 (1–10000) einstellen; CLI-Optionen --workers und --limit überschreiben diese Werte. Das nächste Intervall beginnt nach Abschluss des Scans; fehlgeschlagene Scans werden nach fünf Minuten erneut versucht. Eine PostgreSQL-Session-Advisory-Sperre erlaubt einen geplanten Batch pro Datenbank; unabhängige Host-Sperren verhindern überlappende verwaltete Scans und Konfigurationsänderungen desselben Hosts. Manuelle verwaltete Scans anderer Hosts können gleichzeitig laufen. Ein besetzter Scheduler wird übersprungen, besetzte Hosts werden in einem späteren Lauf berücksichtigt. Ein Prozessabbruch hinterlässt RUNNING; beim nächsten Lauf mit Sperre wird der Eintrag als ABANDONED markiert und wieder fällig. Während SSH- und Netzwerkzugriffen bleibt keine Datenbanktransaktion offen. Der Dienst hat kein gemeinsames Batch-Timeout mehr. Jeder verwaltete Scan läuft in einem überwachten Linux-Prozess mit festem Host-Timeout (standardmäßig 600 Sekunden, einstellbar von 30 bis 3600). Unter [scheduler] host_timeout_seconds = 600 setzen oder pro Host --timeout-seconds bei der Registrierung angeben. Bei Ablauf wird die lokale Prozessgruppe beendet, zugehörige PostgreSQL-Worker-Sitzungen werden beendet und der Scan als FAILED mit host_timeout gespeichert. Bereits abgeschlossene Transaktionen bleiben erhalten. Datenbankausfälle, nicht unterbrechbare Kerneloperationen und losgelöste Remote-Prozesse können die Bereinigung verzögern; das garantiert keine Beendigung entfernter Prozesse. Jeder Worker benötigt eine eigene Datenbanksitzung und Kapazität für kurzlebige Transaktionen. Der Batch teilt die konfigurierte HTTP-Rate auf die Worker auf; gleichzeitige manuelle Scans und andere Dienste haben eigene Limits. Die Worker-Anzahl begrenzt geplante Parallelität, nicht sämtliche unabhängigen manuellen Prozesse. Ad-hoc-Scans desselben Hosts nicht parallel ausführen, sofern doppelte Snapshots unerwünscht sind.

## Historische CVE-Befunde

```text
host-history --host-key server-01
assessment-show --assessment-id 1
assessment-show --assessment-id 1 --status VULNERABLE
host-cve-history --host-key server-01 --cve CVE-2025-1234
assess-host --snapshot-id 1 --store
```

Alle verwalteten Scans speichern automatisch ihre Befunde. Vorhandene Snapshots lassen sich gegen aktuelle Daten neu bewerten und mit --store zusätzlich speichern. Das erzeugt einen neuen Befundstand, ohne ältere zu ersetzen. Optional können mit assess-host --evidence-file verifizierte Nachweise für den konkreten Snapshot übergeben werden. Alte Nachweise nicht ungeprüft auf einen neueren Snapshot übertragen.

Migration 0010 ergänzt managed_hosts, host_scan_runs, host_assessments und host_assessment_findings. Gespeichert werden die genaue Regel, Vendor-Feed-Snapshot-ID, Hash und Prüfzeit, CSAF-Revisionsverweise, Paketversion, Architektur, Repository-Evidenz und Statuszähler. Die Abfragen verwenden einen konsistenten PostgreSQL-Snapshot; historische Befunde und Scan-Abschluss werden gemeinsam committed. Inventar und Scan-Zuordnung werden atomar gespeichert und bleiben bei späteren Bewertungsfehlern erhalten. Befunde sind nach CVE und Status indiziert, Abfragen unterstützen Seitenaufteilung. Über die Anwendung werden historische Einträge nur angehängt; Datenbankadministratoren behalten ihre regulären Rechte. Es erfolgt keine automatische Löschung.

Scan-Status: RUNNING, COMPLETED, PARTIAL, FAILED und ABANDONED. COMPLETED bedeutet erfolgreiche Verarbeitung ohne erkannte Abdeckungslücke, nicht Schwachstellenfreiheit. PARTIAL umfasst fehlende oder nicht kürzlich geprüfte erwartete Feeds mit Regeln für die Host-Version, ungeklärte UNKNOWN-Befunde, Probleme bei der Repository-Beobachtung oder aktive Binärquellen ohne erfolgreiche Live-Prüfung bei angeforderter Live-Verifikation. Die Zähler beziehen sich auf einzelne Herstellerregel-Befunde, nicht eindeutige CVEs. Ein Paket ohne Regel oder eine nicht beobachtete CVE (NOT_OBSERVED) beweist keine Behebung. Automatische Scans erfinden keine Paketherkunft oder Produktstream-Nachweise; viele Befunde können deshalb trotz verifiziertem Paketkandidaten UNKNOWN bleiben. Vollständige historische Distributionsabdeckung, Kernel-/Livepatch-Bewertung, Konfliktauflösung und Weboberfläche bleiben separate Aufgaben. Automatische Ereignisse und Versand siehe [Benachrichtigungen](notifications.md).

Die [REST-API](rest-api.md) unterstützt ebenfalls vorgemerkte Scans aktiver Hosts. API-Anforderungen werden bei der Auswahl priorisiert und bis zur Abholung zusammengefasst. Host-Verwaltung und API-Scan-Anforderungen bewahren die Inventarhistorie.

## Zeitbudget der Live-Paketquellenprüfung

Verwaltete Scans unterscheiden SSH-Inventar, Integritätsprüfung, Live-Paketquellenprüfung, CVE-Abgleich und Speicherung. Der optionale Live-Teil läuft in einem getrennten Prozess mit maximal 120 Sekunden und höchstens der Hälfte der verbleibenden Scanzeit abzüglich Sicherheitsreserve. Bei Zeitüberschreitung oder Workerfehler bleibt das SSH-/Cache-Inventar erhalten; der Scan bewertet CVEs weiter und meldet PARTIAL mit der entsprechenden Repository-Ursache. Unvollständige Live-Ergebnisse werden nicht als verifiziert übernommen. Der gesamte Host-Timeout bleibt unverändert. Cache-only überspringt die Live-Prüfung bewusst. Diese Änderung ersetzt noch keinen gemeinsamen Repository-Cache.

## Bedarfsgesteuerte Linux-Feeds

Nur die zuletzt per SSH erkannten Distributionen und Releases registrierter Hosts (auch deaktivierter Hosts) werden in `linux_package_rules` gepflegt. Ohne Inventar erfolgt kein spekulativer Import. Nach dem ersten erfolgreichen Inventar eines neuen Hosts berücksichtigt der nächste Feed-Timer dessen Release; ein weiterer Scan nutzt die importierten Regeln. RPM-Major-Regeln bleiben für passende Minor-Releases erhalten. Distributionsarchive werden nur bei Bedarf abgerufen; gemeinsame Archive wie Canonical OSV enthalten weiterhin mehrere Releases. Nur passende Regeln werden gespeichert; vollständige Originalarchive sind gemäß Speicherstrategie optional. Änderungen des Bedarfs erzwingen eine neue Projektion auch bei identischem SHA256/ETag. Nicht benötigte Regeln werden beim nächsten Feed-Lauf automatisch entfernt. Fedora wird für erkannte Release-/Architekturpaare über den Linux-Timer abgefragt; fehlende Herstellerdaten bleiben eine Abdeckungslücke. Kali/Manjaro erhalten dadurch keine fremden Feeds ausschließlich für Referenzvergleiche; vorhandene passende native Host-Feeds können weiterhin Referenzkandidaten liefern.

`python -m patchbeacon prune-linux-rules` zeigt Hosts, benötigte Releases und löschbare Regeln. `--apply` löscht nur diese aktuellen Regeln transaktional. Host-Inventare, Scan-Historie, CSAF und Originalarchive bleiben erhalten. Bei einer großen einmaligen Bereinigung zunächst Dienste und Timer stoppen, Datenbank sichern und genügend freien Speicher prüfen. Danach kann ein Administrator separat `VACUUM (FULL, ANALYZE) linux_package_rules;` ausführen, um Dateisystemspeicher zurückzugewinnen. Dies erfordert zusätzlichen freien Speicher und exklusiven Tabellenzugriff. Kein automatisches VACUUM FULL.

## Speicherstrategie

Die Revisionshistorie von CSAF bleibt vollständig erhalten. Neue Linux-Feed-Snapshots speichern standardmäßig nur SHA256, Quelle, Zeitpunkt und die benötigten Regeln, nicht das vollständige Archiv. Mit `[storage] retain_linux_feed_payloads = true` kann die Archivaufbewahrung für künftige neue Snapshots wieder aktiviert werden. Historische Regel- und Scanbefunde enthalten weiterhin ihre kopierte Evidenz; die vollständigen Linux-Archive sind ohne Aufbewahrung nicht lokal reproduzierbar.

Bei geänderten Linux-Feeds werden die benötigten Regeln über eine temporäre PostgreSQL-Staging-Tabelle (COPY) abgeglichen. Identische Zeilen bleiben unverändert, weggefallene Regeln werden gelöscht und nur neue/geänderte eingefügt. Die Feed-State-Zeile referenziert den aktuellen Snapshot; Regelzeilen behalten den Snapshot ihrer letzten Änderung. Der Abgleich ist transaktional, benötigt aber zusätzlichen temporären Platz.

Der Speicherwächter stoppt Feed-Importe und Hostscans unterhalb von 5 GiB oder 10 % freiem Speicher (der größere Wert gilt). Konfigurierbar in `[storage]`: `min_free_mib`, `min_free_percent`, `paths`, `max_database_mib` (0 = kein Größenlimit). Die lokale Prüfung umfasst /, /tmp und, falls vorhanden, /var/lib/postgresql; zusätzliche Mounts müssen angegeben werden. Bei externer PostgreSQL-Instanz ist der freie Speicher des DB-Servers separat zu überwachen. Die Prüfungen sind keine harte Quota.

`python -m patchbeacon storage-report` zeigt Datenbank- und Tabellengrößen, freie lokale Kapazität und Archivlast. `prune-storage` zeigt entbehrliche alte Linux-Archivkopien (aktuelle bleiben erhalten). `--history-days 30` berücksichtigt zusätzlich alte Scanbefunde; neueste Inventare, Scans und Bewertungen pro Host sowie Bewertungen mit Benachrichtigungsereignissen bleiben erhalten. Nur mit `--apply` wird gelöscht. Für die Historienbereinigung Monitoring stoppen; bei laufenden Scans bricht die Bereinigung ab. Keine automatische Löschung alter Scan-Historie oder Backups. Normaler VACUUM macht Platz wiederverwendbar, VACUUM FULL nur bei genügend Platz und Wartungsfenster. 

Automatisch überwachtes `/tmp` erhält eine eigene Mindestreserve von 128 MiB (`tmp_min_free_mib`) oder dem konfigurierten freien Prozentsatz, je nachdem welcher Wert größer ist. Damit blockiert ein kleines tmpfs nicht grundsätzlich alle Scans. Die persistenten Volumes behalten ihre 5-GiB-/10-Prozent-Reserve. Wird `/tmp` ausdrücklich unter `paths` angegeben, gilt dafür die persistente Mindestreserve. `storage-report` zeigt den jeweiligen Typ (persistent/temporary).

### Deduplizierte Befundhistorie

Migration 0021 überführt vorhandene Befunde verlustfrei in eine gemeinsame, SHA256-adressierte Ablage (`host_finding_payloads`). Unveränderte Befundinhalte werden über Hostscans hinweg wiederverwendet; geänderte Inhalte erhalten eine neue unveränderliche Kopie. `host_assessment_findings` speichert weiterhin eine schmale Referenz je Befund und Scan einschließlich der ursprünglichen Feed-, Regel- und Beobachtungsdaten. Die Leseansicht `host_assessment_finding_details` rekonstruiert das ursprüngliche JSON. Historie, Filter, CVE-Verlauf und Benachrichtigungen bleiben erhalten. Dies ist Inhaltsdeduplizierung, keine vollständige Delta-Kette: Referenzzeilen und Inventare wachsen weiterhin. Eine explizite Historienbereinigung entfernt anschließend nicht mehr referenzierte Befundinhalte. Die Migration benötigt vorübergehend zusätzlichen Speicher für neue Zeilen, WAL und Backup; physische Altseiten werden erst durch VACUUM wiederverwendbar. Kein automatisches VACUUM FULL.
