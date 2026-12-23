# Linux-Monitoring (Entwicklungsvorschau)

Zielumfang: Debian, Ubuntu, openSUSE, SLES, RHEL, Fedora, Arch, Manjaro, Kali, Rocky Linux und AlmaLinux. Release-Reihen, die erstmals ab 2018 veröffentlicht wurden, einschließlich abgekündigter Versionen, soweit Daten verfügbar sind. CVEs werden nicht nach Veröffentlichungsjahr gefiltert. Siehe [Release-Matrix](supported-linux.md). Die historische Abdeckung hängt von den Herstellerarchiven ab und ist noch nicht für jedes Release verifiziert.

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

Bei Kali nur bei passender Referenz `--upstream-release sid` ergänzen. Die tatsächliche Snapshot-ID wird bei der Erfassung ausgegeben.

SSH arbeitet lesend mit verpflichtender Host-Key-Prüfung. Kein Root-Konto verwenden; Schlüssel schützen und den vertrauenswürdigen Host-Key unabhängig hinterlegen. Paketlisten bleiben lokal. Keine Aktualisierung, Installation oder Änderung auf dem Zielhost.

Die Nachweisdatei enthält manuell verifizierte Angaben je Paketordinal, beispielsweise:

```json
{"0":{"origin_verified":true,"repository_checked":true,"source_candidate_scope_verified":true,"source_candidate_version":"1.0-2","verified_scopes":[]}}
```

Nur tatsächlich geprüfte Angaben für den Snapshot setzen. Für Binärpaketregeln binary_candidate_version und binary_candidate_scope_verified verwenden. Bei Produktstreams muss der exakte scope_key in verified_scopes stehen. Kandidaten müssen zum Quell- oder Binärpakettyp passen. Automatische Herkunfts- und Repository-Kandidatenerkennung, gespeicherte Befundhistorie, geplante Host-Scans, Kernel-/Livepatch-Bewertung und Konfliktauflösung fehlen noch.

Die Ergebnisse behalten einzelne Quellenbefunde und verknüpfen passende CSAF-CVE-IDs. Ein CSAF-Verweis allein beweist weder Paketbetroffenheit noch einen Upstream-Fix. UNKNOWN und Pakete ohne Regeln sind kein Sicherheitsnachweis. PATCHED bezieht sich nur auf die konkrete Regel. Repository-Verfügbarkeit bedeutet, dass ein verifizierter Kandidat die Fixgrenze erfüllt; Installierbarkeit und Abhängigkeiten sind nicht geprüft.

Siehe [Architektur](architecture.md). Herstellerdaten unterliegen eigenen Nutzungsbedingungen; vor einer Weiterverteilung sind die jeweiligen Datenlizenzen zu prüfen.
