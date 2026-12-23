# Live-Repository-Prüfung und Vertrauen

[English](../en/repository-trust.md)

PatchBeacon erfasst Repository-Konfiguration und Paketcache über abgesichertes SSH und prüft anschließend freigegebene öffentliche und ausdrücklich erlaubte private HTTPS-Repositories vom Collector aus. Kein Produktiv-Zielsystem wird aktualisiert, keine Pakete werden installiert und keine Repository-Zugangsdaten oder privaten URLs übernommen. Der Collector lädt Metadaten und ausgewählte Paketdateien über HTTPS herunter; der Anbieter kann die angefragten Paketnamen sehen. Pakete werden geprüft und geparst, niemals ausgeführt.

## Automatische Vertrauensprüfung

Der geprüfte Katalog erkennt bekannte Docker-Repository-Wurzeln für Debian, Ubuntu und unterstützte RPM-Familien sowie offizielle Debian-11–13- und Ubuntu-Archive mit bekannten Suites. Er verwendet fest hinterlegte vollständige primäre OpenPGP-Fingerabdrücke und lädt öffentliche Schlüssel über HTTPS. Beliebige neu erkannte Quellen werden nicht automatisch kontaktiert oder vertraut. Ein kompromittierter Zielhost kann keine Vertrauensanker hinzufügen.

Für weitere öffentliche Quellen [repository-trust.example.toml](../../config/repository-trust.example.toml) nach /etc/patchbeacon/repository-trust.toml kopieren. Datei und lokale öffentliche Schlüssel vor unberechtigten Änderungen schützen. Repository-ID über `repositories --snapshot-id ID` ermitteln und den Fingerabdruck des Herausgebers unabhängig verifizieren. Distribution, Release, Repository-ID, konfigurierten Endpunkt und bei APT Suite/Komponente/Architektur festlegen. Als Basis-URL die tatsächliche aufgelöste HTTPS-Repository-Wurzel angeben; ein Metalink ist keine Paketwurzel. Ein absoluter lokaler öffentlicher Schlüssel oder eine explizit freigegebene HTTPS-key_url mit fest gepinnten vollständigen Fingerabdrücken ist möglich. Schlüsselrotationen erfordern eine unabhängige Prüfung. Explizit passende Regeln haben Vorrang vor dem eingebauten Katalog.

Live-Prüfungen laufen beim scan-host automatisch, sofern nicht --cache-only angegeben wird. Standardmäßig ist der eingebaute Katalog aktiv. builtin_docker=false oder builtin_distribution=false deaktiviert die jeweilige Gruppe. --live-policy kann auf eine andere lokale Richtliniendatei zeigen. Standardmäßig werden höchstens 20 Paketdateien pro Scan geprüft (0–50 konfigurierbar), maximal 64 MiB pro Datei und 64 Repository-Wurzeln. Nicht geprüfte Pakete gelten nicht als verifiziert. RPM benötigt rpm und rpmkeys auf dem Collector; GnuPG wird für alle Paketfamilien benötigt.

## Prüfkette

- APT: gepinnte InRelease-Signatur, Suite/Architektur/Komponente, signiertes Datum und gegebenenfalls Valid-Until, SHA-256 des Index, Paketgröße und SHA-256 sowie Identität im Paket-Control-Archiv (einschließlich Quellname/-version, soweit verfügbar). Keine Maintainer-Skripte werden ausgeführt. Auch separate Release.gpg-Signaturen werden unterstützt, wenn InRelease fehlt.
- RPM: signiertes repomd.xml, sofern veröffentlicht, Prüfsumme des Primary-Index, Paketprüfsumme und Größe, starke RPM-Signatur und Payload-Digest mit isolierter RPM-Datenbank sowie genaue NEVRA-Identität. Ein unsignierter Index bleibt als solcher markiert, auch wenn die Paketsignatur stimmt.
- Pacman: signierte Datenbank, sofern veröffentlicht, Paketprüfsumme, Größe, separate oder eingebettete OpenPGP-Signatur mit gepinntem Packager-Fingerabdruck und .PKGINFO-Identität. Arch-/Manjaro-Web-of-Trust-Schlüsselrotation wird noch nicht automatisch übernommen; explizit freigegebene Schlüssel sind erforderlich.

## Bedeutung der Ergebnisse

| Feld | Bedeutung |
|---|---|
| FIX_VERSION_IN_CACHE | Cache-Version erreicht die Hersteller-Fixgrenze |
| FIX_VERSION_IN_LIVE_INDEX | Live-Index enthält passende Version; Datei nicht verifiziert |
| VERIFIED_PACKAGE_AVAILABLE | Konfigurierte aktive Quelle mit passender Version und erfolgreich verifizierter Paketdatei |
| NO_MATCH_IN_CACHE | Keine beobachtete Version erreicht die Fixgrenze |
| UNKNOWN | Keine ausreichenden Nachweise |

Dateiverfügbarkeit (DOWNLOADED, NOT_FOUND, ACCESS_DENIED, NETWORK_OR_LIMIT_ERROR, SIZE_LIMIT, NOT_CHECKED) und kryptografisches Vertrauen (VERIFIED, REJECTED, UNKNOWN) sind getrennt. Eine gültige Paketsignatur beweist weder CVE-Behebung noch die Authentizität installierter Dateien oder die Installierbarkeit aller Abhängigkeiten. Hersteller-Produktstream und Paketherkunft werden separat bewertet. Ein Download vom Collector beweist keine Konnektivität vom Zielhost. RPM-/Pacman-Metadaten enthalten nicht immer einen signierten Aktualitätszeitpunkt; die Abrufzeit allein schützt nicht vor Rollback.

Private Repositories nutzen einen getrennten TLS-verifizierten, auf Origin und Pfad beschränkten Client mit expliziten RFC1918-/ULA-CIDRs und ohne Redirects. Der SSRF-Schutz des öffentlichen HTTP-Clients wird nicht umgangen. Authentifizierte öffentliche Quellen und zielhostseitige Erreichbarkeitsprüfungen fehlen noch. Fehlende, nicht unterstützte oder gescheiterte Prüfungen bleiben sichtbar; fehlende Evidenz ist kein Sicherheitsnachweis.

## Tests

Die [Host-Testmatrix](../../.github/workflows/host-matrix.yml) verwendet eine native Ubuntu-24.04-VM von GitHub Actions und temporäre Distributionscontainer mit echten OpenSSH-Verbindungen und Paketmanagern. Dies sind keine separaten physischen Server und keine Zertifizierung jeder historischen Version oder Architektur. Öffentliche Docker-DEB-/RPM-Dateien und ein Arch-Pacman-Paket werden separat real heruntergeladen. Dem RHEL-7-UBI-Image fehlen OpenSSH-Abhängigkeiten in seinen öffentlichen Repositories; für den SSH-Smoke-Test ist ein autorisiertes RHEL-7-System mit installiertem OpenSSH erforderlich. Es werden keine Subscription- oder Produktivzugangsdaten hinterlegt.

Für einen autorisierten Testhost mit einem unprivilegierten Benutzer und unabhängig verifiziertem Host-Key:

```bash
python backend/tests/ssh_lab_smoke.py --host lab.example --port 22 \
  --user monitor --key /secure/key --known-hosts /secure/known_hosts \
  --distribution rhel
```

Siehe [Linux-Monitoring](linux-monitoring.md) und [unterstützte Releases](supported-linux.md).

## Interne und externe Vertrauensrichtlinien getrennt verwalten

In /etc/patchbeacon/repository-trust.toml öffentliche Quellen unter `[[external_repositories]]`, private Quellen unter `[[internal_repositories]]` eintragen. Der bisherige Abschnitt `[[repositories]]` bleibt als Alias für externe Quellen gültig. Jede Quelle hat eigene gepinnte Signatur-Fingerabdrücke. Bei internen Quellen sind ein lokaler öffentlicher Schlüssel und explizite allowed_cidrs verpflichtend. Möglichst kleine Netze (idealerweise eine einzelne freigegebene IP) verwenden. Optional schränkt host_keys die Richtlinie auf benannte Inventar-Hosts ein. Nicht passende Richtlinien gewähren keinen Zugriff.

Interne Einträge unterstützen HTTPS am konfigurierten Port, eine eigene CA über ca_file, auth=none/basic/bearer (password_file oder token_file) und optional client_cert/client_key für mTLS. Zugangsdaten stammen aus absoluten lokalen Dateien mit eingeschränkten Berechtigungen, niemals aus URLs des Zielhosts. Richtliniendatei, Schlüssel und Zugangsdaten unter administrativer Kontrolle außerhalb des Git-Repositorys aufbewahren. Der interne Client verweigert Redirects, DNS-Ergebnisse außerhalb der erlaubten CIDRs, Loopback-/Link-Local-Adressen und Anfragen außerhalb der freigegebenen Origin bzw. des Pfads. Je Repository-Wurzel eine eigene Richtlinie anlegen. Reine HTTP-Quellen und beliebige authentifizierte öffentliche Quellen werden nicht unterstützt.

Siehe [Beispielkonfiguration](../../config/repository-trust.example.toml). Vor einem Scan die Konfiguration und lokale Schlüssel ohne Netzwerkzugriff prüfen:

```bash
python -m patchbeacon check-repository-policy --policy /etc/patchbeacon/repository-trust.toml
```

Eine öffentliche Schlüssel-URL wird bei dieser Offline-Prüfung nicht abgerufen. Signaturen werden beim Scan geprüft.

## Integrität installierter Dateien

Mit `--verify-installed 100` beim scan-host bis zu 100 installierte Pakete überprüfen (zulässig: 1–1000; optional). Native Befehle: dpkg --verify, rpm -V --noscripts --nodeps oder pacman -Qkk. Migration 0009 speichert die Ergebnisse im Snapshot; repositories und assess-host zeigen sie an. Keine rohen Dateipfade werden gespeichert, nur Paketidentität, Status und Anzahl der Diagnosezeilen. NO_DIFFERENCES_REPORTED bedeutet keine gemeldete Abweichung, nicht eine vollständige kryptografische Prüfung jeder Datei. DIFFERENCE_OR_UNREADABLE kann normale Konfigurationsänderungen oder fehlende Leserechte bedeuten; UNKNOWN steht für nicht verfügbare oder mehrdeutige Prüfungen. Kein privilegiertes Konto, keine Installation und keine Verify-Skripte. Eine kompromittierte lokale Paketdatenbank ist kein vertrauenswürdiger Attestierungsnachweis. Das Limit begrenzt die Laufzeit; ungeprüfte Pakete werden ausdrücklich gezählt.
