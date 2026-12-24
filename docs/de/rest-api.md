# REST-API und lokale Benutzerverwaltung

[English](../en/rest-api.md)

Die versionierte REST-API verwendet FastAPI und Uvicorn mit PostgreSQL-gestützten lokalen Konten und widerrufbaren Bearer-Sitzungen. Voraussetzung sind das aktuelle Backend und mindestens Migration 0013. Es gibt keine öffentliche Registrierung. Manuelle Installation hat kein Standardkonto; der [Ubuntu-Installer](ubuntu-installer.md) erzeugt auf leerer Datenbank Admin mit verpflichtendem Initialpasswortwechsel.

## Installation und erstes Administratorkonto

Vor dem Upgrade der Python-Umgebung und Migration bis head laufende PatchBeacon-Dienste und Timer stoppen; siehe [Installation](installation.md). Erstes Administratorkonto interaktiv unter dem Dienstbenutzer anlegen:

```bash
sudo -u patchbeacon /opt/patchbeacon/.venv/bin/python -m patchbeacon api-bootstrap-admin --username admin
```

Das Passwort wird zweimal ohne Anzeige abgefragt, nicht als Befehlsargument übergeben. Bootstrap ist nur bei leerer Benutzertabelle zulässig. Passwörter benötigen 12–256 Zeichen (maximal 1024 UTF-8-Bytes). Ein vertrauenswürdiger lokaler Administrator kann ein Konto interaktiv mit api-reset-password --username NAME wiederherstellen. Kein öffentlicher Reset-Endpunkt.

API-Dienst installieren und starten:

```bash
sudo install -m 0644 /opt/patchbeacon/deploy/systemd/patchbeacon-api.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now patchbeacon-api.service
```

Der Dienst lauscht ausschließlich auf 127.0.0.1:8765. Das [Apache-Proxy-Beispiel](../../deploy/apache/patchbeacon-api.example.conf) in einen bestehenden HTTPS-VirtualHost mit gültigem Zertifikat, mod_proxy, mod_proxy_http und mod_headers einbinden. Zugriff auf das Management-Netz begrenzen. Uvicorn nicht direkt veröffentlichen und keine unverschlüsselte HTTP-API anbieten. Der Loopback-Listener setzt vertrauenswürdige lokale Betriebssystembenutzer voraus. Für das Frontend dieselbe HTTPS-Origin verwenden; CORS ist nicht aktiviert. Authorization-Header und Request-Bodies niemals protokollieren. Das Beispiel ist ein Proxy-Ausschnitt, kein vollständiger TLS-VirtualHost oder Webfrontend.

## Rollen

| Berechtigung | admin | operator | viewer |
|---|---|---|---|
| Hosts, Inventar, Repositories, CVEs und Benachrichtigungen lesen | ja | ja | ja |
| Scan eines aktiven Hosts anfordern | ja | ja | nein |
| Hosts registrieren, ersetzen, aktivieren oder deaktivieren | ja | nein | nein |
| Benutzer anlegen, Rollen ändern, Konten deaktivieren, Passwörter zurücksetzen | ja | nein | nein |
| Administrative Audit-Einträge lesen | ja | nein | nein |

Die Rollen gelten für die gesamte Instanz. Host-/Gruppenrechte, SSO, MFA und LDAP fehlen noch. Administratoren sind vertrauenswürdige Infrastrukturverantwortliche, keine untrusted Tenants. Hostregistrierung niemals unvertrauenswürdigen Personen erlauben.

## Anmeldung

POST /api/v1/auth/login erwartet JSON mit username und password und liefert access_token, token_type, expires_at und role. Das Token bei geschützten Anfragen im Header Authorization: Bearer TOKEN mitsenden. Keine Zugangsdaten in URLs oder Browser-Tokens in persistentem localStorage speichern. Das native Frontend hält Tokens ausschließlich im Arbeitsspeicher. Siehe [Weboberfläche](web-interface.md). Tokens bestehen aus 32 zufälligen Bytes, laufen nach acht Stunden ab und werden nur als SHA-256-Hash gespeichert. Passwörter verwenden Argon2id (64 MiB, drei Iterationen, Parallelität 2). Die Anmeldung begrenzt auf fünf Fehlversuche je bekanntem aktivem Konto in 15 Minuten und 60 Versuche pro Minute instanzweit. Erfolgreiche Anmeldung setzt den Kontozähler zurück. Das einfache Limit kann für vorübergehende Anmeldeblockaden missbraucht werden; API-Zugriff einschränken und gegebenenfalls zusätzliche Proxy-Schutzmaßnahmen vorsehen.

POST /auth/logout widerruft das aktuelle Token. POST /auth/password erwartet old_password und new_password und widerruft bei Erfolg alle Sitzungen. Rollen-, Aktivierungs- oder Passwortänderungen widerrufen ebenfalls alle betroffenen Sitzungen. Bereits laufende Anfragen können nach einem Widerruf noch fertig werden. Der letzte aktive Administrator kann weder deaktiviert noch herabgestuft werden. Benutzernamen unterscheiden Groß-/Kleinschreibung. Ein Installer-Konto mit ausstehendem Initialpasswortwechsel kann nur die eigene Sitzung ansehen, das Passwort ändern oder sich abmelden; alle anderen authentifizierten Endpunkte verweigern den Zugriff. Administrative Benutzer- und Hoständerungen sowie Scan-Aufträge werden mit Akteur, Aktion, Ziel und Zeit protokolliert, ohne Zugangsdaten.

Das vollständige Schema ist authentifiziert über GET /api/v1/openapi.json abrufbar. Interaktive Swagger- und ReDoc-Seiten sind deaktiviert. Der öffentliche Health-Endpunkt zeigt nur einen statischen Status, keine Datenbankbereitschaft.

## Endpunkte

Alle Pfade relativ zu /api/v1.

| Methode und Pfad | Mindestrolle |
|---|---|
| GET /health | öffentlich |
| POST /auth/login | öffentlich |
| GET /auth/me; POST /auth/logout; POST /auth/password | viewer |
| GET /overview; GET /hosts; GET /findings | viewer |
| GET /hosts/{host_key}/config | admin |
| GET /hosts/{host_key}/history | viewer |
| GET /hosts/{host_key}/cves/{cve} | viewer |
| GET /assessments/{assessment_id} | viewer |
| GET /snapshots/{snapshot_id}/packages | viewer |
| GET /snapshots/{snapshot_id}/repositories | viewer |
| GET /cves/{cve}/advisories | viewer |
| GET /notifications; GET /openapi.json | viewer |
| POST /hosts/{host_key}/scan | operator |
| POST /hosts/{host_key}; PUT /hosts/{host_key} | admin |
| PATCH /hosts/{host_key}/state | admin |
| GET /users; POST /users; PATCH /users/{username} | admin |
| GET /audit | admin |
| GET /configuration/repositories; GET /configuration/notifications | admin |

Die meisten Listen unterstützen limit (1–500) und offset. Assessment-Befunde nach cve und status filterbar. Repository-Bericht und Assessment-Zusammenfassung können bei großen Hosts umfangreich sein. JSON-Schreibanfragen sind auf 32 KiB beschränkt; Streaming-Request-Bodies werden nicht akzeptiert. HTTP 401 bei fehlender Anmeldung, 403 bei fehlender Rolle, 404 bei nicht vorhandenen Ressourcen, 409 bei Konflikt oder belegter Ressource, 422 bei ungültigem JSON-Schema und 429 beim globalen Anmeldelimit. Fachliche Validierungsfehler ergeben 400. Detaillierte Validierungsfehler werden nicht zurückgegeben, um Geheimnisse nicht offenzulegen.

## Host-Konfiguration

POST /hosts/{host_key} registriert einen Host. PUT ersetzt Einstellungen ohne Historienverlust. Ein Administrator muss vorher SSH-Schlüssel (0600), verifizierte known_hosts-Datei und optionale Richtliniendatei lokal bereitstellen. identity_file und known_hosts sind Dateinamen in /etc/patchbeacon/ssh; live_policy optional ein Dateiname in /etc/patchbeacon/repository-policies. Symlinks und Pfadwechsel werden abgewiesen. Verzeichnisse und Dateien müssen administrativ kontrolliert und für den Dienst lesbar sein. Die API lädt kein Schlüsselmaterial hoch, gibt es nicht zurück und erzeugt es nicht.

Beispiel-Body:

```json
{
  "hostname": "server01.example.internal",
  "username": "monitor",
  "identity_file": "server-01.key",
  "known_hosts": "known_hosts",
  "interval_minutes": 30,
  "scan_timeout_seconds": 600
}
```

Weitere optionale Felder: port, cache_only, live_policy, verify_installed, upstream_release. Ohne scan_timeout_seconds gilt das globale Scheduler-Timeout. PATCH /hosts/{host_key}/state erwartet {"enabled":false} oder true. Deaktivierung löscht offene Scan-Anforderungen, aber keine Historie. Wiederholte Scan-Anforderungen werden in einem persistenten booleschen Request-Flag zusammengefasst; POST /hosts/{host_key}/scan liefert 202, der Scheduler priorisiert vorgemerkte aktive Hosts. SSH wird nicht im HTTP-Dienst ausgeführt. Eine Anforderung während eines Scans kann einen Folgescan auslösen. Der Host-Timer muss aktiv sein.

## Betriebsgrenzen

Die API nutzt den bestehenden Dienstbenutzer und die bestehende Datenbankrolle; angemeldete Benutzer lesen instanzweit. Für geschützte Einzelinstanzen innerhalb einer administrativen Vertrauensdomäne vorgesehen. Getrennte Datenbankrollen nach Least Privilege, Host-ACLs, stärkere Missbrauchsbegrenzung, MFA/SSO, Bearbeitung der Notification-Richtlinien über die API, automatisches Schlüssel-Onboarding fehlen noch. Das native Browser-Frontend ist verfügbar; siehe [Weboberfläche](web-interface.md). Dies ist kein unabhängiges Security-Audit. Produktive TLS-Zertifikate und Netzwerkbeschränkungen muss der Administrator konfigurieren. Die Backend-Tests prüfen PostgreSQL, Rechte und lokales HTTP; sie zertifizieren nicht jede Apache-/TLS-Installation.

Siehe [Host-Verwaltung](managed-hosts.md) und [Benachrichtigungen](notifications.md).

## CVE-Katalog

`GET /api/v1/cves?since=2026-01-01&limit=50&offset=0` liefert hostunabhängig eindeutige CVE-IDs aus importierten CSAF-Revisionen und aktuellen Linux-Regeln. Optionale Parameter: `since` (ISO-Datum, einschließlich, UTC), `cve` (exakte ID), `include_undated=true` (auch CVEs ohne Datum trotz Filter), `limit` (1–500), `offset`. Ohne Datum werden alle bekannten IDs gelistet. `items`, `total`, `has_more`, `limit`, `offset` werden zurückgegeben; bei leerer Seite nach Offset kann total null sein. Veröffentlichung der Schwachstelle (`release_date`) hat Vorrang; frühestes bekanntes Herstellerveröffentlichungsdatum (`advisory_date`) ist nur ausdrücklich markierter Ersatzwert. `effective_date` und `date_kind` zeigen die Filterbasis. CVE-Jahreszahlen, Importzeitpunkte und Änderungsdaten werden nicht als Veröffentlichungsdatum interpretiert. OSV-Veröffentlichungsdaten werden bei neuen Feed-Importen zusätzlich gespeichert; vorhandene Regeln ohne diese Angabe können bis zum nächsten geänderten Feedstand undatiert bleiben. Der Katalog ist kein vollständiges weltweites CVE-Register. Alle angemeldeten Rollen dürfen ihn lesen.

## Scan-Diagnose und Originalquellen

Die Host-Liste und Scan-Historie zeigen bei PARTIAL konkrete Ursachen aus der gespeicherten Bewertung: fehlender/veralteter Feed, fehlende Release-Regeln, ungeklärte Regelbefunde mit Anzahl und Grund, fehlende Paketquellen-Erfassung oder fehlgeschlagene Live-Indexprüfung mit Repository-ID. Ältere Bewertungen werden aus den verfügbaren gespeicherten Daten erklärt; fehlende historische Details werden ausdrücklich gekennzeichnet. Die API liefert `partial_reasons` bei Hosts und Scan-Historie. `GET /api/v1/cves/{cve}/links` liefert Links zu importierten CERT-Bund-Meldungen (Portal, sofern eindeutig ableitbar, sonst CSAF-JSON) und Distributions-CVE-Seiten bzw. Errata aus aktuellen Regeln. Externe Links sind keine Betroffenheitsnachweise.
