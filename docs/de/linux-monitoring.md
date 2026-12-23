# Linux-Monitoring (Entwicklungsvorschau)

Zielumfang: Debian, Ubuntu, openSUSE, SLES, RHEL, Fedora, Arch, Manjaro, Kali, Rocky Linux und AlmaLinux. Release-Reihen, die erstmals ab 2018 veröffentlicht wurden, einschließlich abgekündigter Versionen, soweit Daten verfügbar sind. RHEL 7.0–7.9 ist eine ausdrückliche Ausnahme von der 2018-Grenze. CVEs werden nicht nach Veröffentlichungsjahr gefiltert. Siehe [Release-Matrix](supported-linux.md). Die historische Abdeckung hängt von den Herstellerarchiven ab und ist noch nicht für jedes Release verifiziert.

## Quellen

- Debian und Arch: öffentliche Security-Tracker im JSON-Format; `sync-linux`; optionaler systemd-Timer alle 30 Minuten.
- Ubuntu, RHEL, openSUSE, SLES, Rocky und AlmaLinux: Adapter für Herstellerdaten in OSV-Archiven; `sync-osv`; optionaler Timer alle sechs Stunden wegen der Archivgröße.
- Fedora: Repository-updateinfo mit Prüfsumme aus repomd; Beispiel `sync-fedora --release 40 --arch x86_64 --archived`. Archivstruktur und Verfügbarkeit variieren. Bei Bedarf Repository über `--repo-url` angeben. Automatische Release-Erkennung und Fedora-Timer fehlen noch.
- Kali und Manjaro: Inventarisierung und Referenzabgleich mit Debian beziehungsweise Arch, ohne daraus bestätigte Befunde abzuleiten. Kali benötigt eine explizite Debian-Referenzversion.

Mehrdeutige OSV-Paketzuordnungen, Produktstreams und CVE-Zuordnungen bleiben UNKNOWN. Archivierte und abgekündigte Releases können unvollständig sein. Aktuelle Feed-Snapshots ersetzen kein vollständiges historisches Revisionsarchiv.

## Nutzung

Datenbankmigration bis head ausführen und Python-Projekt in der virtuellen Umgebung erneut installieren. Anschließend `python -m patchbeacon --config /etc/patchbeacon/config.toml` mit einem Unterbefehl aufrufen:

```text
sync-linux
sync-osv
sync-fedora --release 40 --arch x86_64 --archived
scan-host --host server.example --user monitor --identity-file /secure/id_ed25519 --known-hosts /secure/known_hosts --host-key server-01
assess-host --snapshot-id 1
assess-host --snapshot-id 1 --evidence-file /secure/evidence.json
```

Bei Kali nur bei passender Referenz eine unterstützte Debian-Version angeben, beispielsweise `--upstream-release 13`; die Referenz nicht automatisch unterstellen. Die tatsächliche Snapshot-ID wird bei der Erfassung ausgegeben.

SSH arbeitet lesend mit verpflichtender Host-Key-Prüfung. Kein Root-Konto verwenden; Schlüssel schützen und den vertrauenswürdigen Host-Key unabhängig hinterlegen. Paketlisten bleiben lokal. Keine Aktualisierung, Installation oder Änderung auf dem Zielhost.

Die Nachweisdatei enthält manuell verifizierte Angaben je Paketordinal, beispielsweise:

```json
{"0":{"origin_verified":true,"repository_checked":true,"source_candidate_scope_verified":true,"source_candidate_version":"1.0-2","verified_scopes":[]}}
```

Nur tatsächlich geprüfte Angaben für den Snapshot setzen. Für Binärpaketregeln binary_candidate_version und binary_candidate_scope_verified verwenden. Bei Produktstreams muss der exakte scope_key in verified_scopes stehen. Kandidaten müssen zum Quell- oder Binärpakettyp passen. Repository- und Kandidatenbeobachtungen werden jetzt automatisch erfasst; eine bestätigte Paketherkunft und Live-Verfügbarkeit benötigen weiterhin verifizierte Nachweise. Geplante Host-Scans und gespeicherte Befundhistorie sind verfügbar; siehe [Host-Verwaltung](managed-hosts.md). Kernel-/Livepatch-Bewertung und Konfliktauflösung fehlen noch.

Die Ergebnisse behalten einzelne Quellenbefunde und verknüpfen passende CSAF-CVE-IDs. Ein CSAF-Verweis allein beweist weder Paketbetroffenheit noch einen Upstream-Fix. UNKNOWN und Pakete ohne Regeln sind kein Sicherheitsnachweis. PATCHED bezieht sich nur auf die konkrete Regel. Repository-Verfügbarkeit bedeutet, dass ein verifizierter Kandidat die Fixgrenze erfüllt; Installierbarkeit und Abhängigkeiten sind nicht geprüft.

Siehe [Architektur](architecture.md). Herstellerdaten unterliegen eigenen Nutzungsbedingungen; vor einer Weiterverteilung sind die jeweiligen Datenlizenzen zu prüfen.

## Automatische Paketquellenerkennung

Die Migrationen 0007 und 0008 speichern konfigurierte Repositories, Paketversionen aus dem Cache und Hinweise auf die installierte Paketherkunft zu jedem Inventar-Snapshot. Nach dem Upgrade erneut scannen. Ergebnisse abrufen:

```text
repositories --snapshot-id 1
assess-host --snapshot-id 1
```

APT unterstützt .list und deb822-.sources-Dateien, effektive Cache-Quellen, die per Paketpolitik ausgewählte Version und Quellpaketinformationen. DNF/YUM verwenden Repository-Abfragen aus dem Cache; für RHEL 7 existiert zusätzlich ein yum-list-Fallback. Zypper nutzt die Repository-Liste und vorgeschlagene Updates im XML-Format. Pacman löst eingebundene Konfigurationen auf und liest lokale Sync-Datenbanken. Deaktivierte und externe Quellen werden erfasst, soweit erkennbar. Sonderkonfigurationen, nicht verfügbare Caches und fehlende Leserechte können die Abdeckung einschränken. Es werden keine Pakete installiert und keine Repository-Aktualisierung angefordert; native Abfrageprogramme können eigene Logs oder temporäre Cache-/Lock-Dateien anlegen. Für normale lesbare Caches sind keine Root-Rechte erforderlich.

Repository-URLs werden als Schema/Hostname/Port und Pfad-Fingerabdruck gespeichert; Benutzerinformationen, vollständige Pfade, Query-Parameter und Fragmente werden nicht persistiert. Die Live-Prüfung ruft nur freigegebene öffentliche oder ausdrücklich erlaubte private HTTPS-Repository-Wurzeln ab, keine beliebigen erkannten Endpunkte. Siehe [Repository-Vertrauen](repository-trust.md). DISTRIBUTION_DOMAIN_HINT, EXTERNAL_OR_MIRROR und UNKNOWN_OR_LOCAL sind Hinweise, keine kryptografischen Vertrauensnachweise. Vom Paketmanager aufgezeichnete Herkunft und gleiche Version im Cache sind unterschiedliche Evidenztypen.

Für passende CVE-Regeln meldet repository_intelligence Cache-Befunde oder die in [Repository-Vertrauen](repository-trust.md) beschriebenen Live-Status, einschließlich VERIFIED_PACKAGE_AVAILABLE. Ersteres ist lediglich eine passende Versionsgrenze, kein bestätigter Fix und keine Live-Downloadprüfung. APT-Quellpaketregeln vergleichen die Quellversion statt der Version eines Binär-Rebuilds. Architektur, Distribution und Release werden berücksichtigt; Produktstreams und externe Pakete benötigen zusätzliche Verifikation. repository_update_candidates listet auch neuere Cache-Versionen ohne CVE-Bezug. Eine Beobachtung älter als 24 Stunden gilt als veraltet; ein frischer Scan garantiert keine aktuellen Hersteller-Metadaten. NO_MATCH_IN_CACHE bedeutet nicht, dass kein Fix existiert. Das bisherige Feld repository_fix bleibt UNKNOWN, solange keine verifizierten Nachweise für eine definitive Aussage vorliegen.

Die reguläre RHEL-7-Wartung endete am 30. Juni 2024. Aktuelle begrenzte ELS-Updates erhalten nur entsprechend berechtigte RHEL-7.9-Systeme. PatchBeacon-Support verlängert nicht den Hersteller-Support.

Optionale Integritätsprüfungen installierter Dateien sind mit scan-host --verify-installed LIMIT möglich. Siehe [Repository-Vertrauen](repository-trust.md) für private Quellen, Zugangsdaten und Prüfgrenzen.
