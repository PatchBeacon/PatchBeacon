# Benachrichtigungen

[English](../en/notifications.md)

Voraussetzung ist Datenbankmigration 0011. Ereignisse werden in derselben PostgreSQL-Transaktion wie das verwaltete Assessment und der Scan-Abschluss gespeichert. Der Versand läuft getrennt: Ein nicht erreichbarer Mailserver blockiert keine Host-Scans. Standardmäßig ist kein Empfänger aktiviert.

## Ereignistypen

Für jeden Versandkanal lassen sich die Auslöser unabhängig auswählen.

| Ereignis | Bedeutung |
|---|---|
| CVE_CANDIDATE | Möglicher Paket-/CVE-Treffer, keine bestätigte Betroffenheit |
| VULNERABLE | Herstellerregel und verifizierte Produktzuordnung/Herkunft bestätigen eine verwundbare installierte Version |
| CSAF_VENDOR_FIX_REPORTED | Verknüpfte CSAF-Meldung enthält vendor_fix; Produktbetroffenheit ist nicht verifiziert |
| DISTRO_FIX_REPORTED | Passende Distributionsregel meldet eine korrigierte Version oberhalb der installierten Version |
| REPOSITORY_PACKAGE_VERIFIED | Passendes neueres Paket aus einer konfigurierten aktiven Quelle wurde heruntergeladen und verifiziert; Signatur allein beweist keine CVE-Behebung |
| REPOSITORY_FIX_AVAILABLE | Für einen bestätigten verwundbaren Befund wurde ein tatsächlich passender Repository-Fix separat verifiziert |
| PATCHED | Eine zuvor bestätigt verwundbare Regel meldet PATCHED; keine widersprechende VULNERABLE-Beobachtung für dasselbe Paket/dieselbe CVE im aktuellen Assessment |

Hersteller-Fix, Distributions-Fix, signierte Paketverfügbarkeit und bestätigter Repository-Fix sind getrennte Ereignisse. UNKNOWN, veraltete Feeds, fehlende Befunde und fehlgeschlagene Scans beweisen keine Behebung. Automatische Scans erfinden keine Herkunfts- oder Produktstream-Nachweise. Bestätigte Befunde benötigen gegebenenfalls zusätzliche verifizierte Evidenz. PATCHED gilt für den einzelnen Befund, nicht den gesamten Host.

Ereignisse entstehen nach einem verwalteten Host-Scan, nicht unmittelbar beim Feed-Import. Eine Ad-hoc-Neubewertung dient normalerweise nur der Historie. Für den neuesten Snapshot eines registrierten Hosts kann ein Administrator bewusst Benachrichtigungen erzeugen:

```text
assess-host --snapshot-id 1 --evidence-file /etc/patchbeacon/evidence.json --store --notify
```

Nur unabhängig geprüfte, für diesen Snapshot aktuelle Nachweise verwenden.

Ereignisse werden anhand von Host, CVE, Paket, Architektur, Datenquelle, Regel-Scope, Ereignistyp und gegebenenfalls Fix-/Kandidatenversion oder Advisory-Identität dedupliziert. Wiederholte Scans erzeugen nicht jedes Mal dieselbe Meldung. Eine neue Fix-/Kandidatenversion kann ein neues Ereignis auslösen. Diese erste Ereignishistorie ist noch kein vollständiger Incident-Lebenszyklus: Eine erneut auftretende identische Schwachstelle oder eine weitere Advisory-Revision mit derselben Identität erzeugt nicht automatisch eine erneute identische Meldung.

## Versandkanäle einrichten

[notifications.example.toml](../../config/notifications.example.toml) nach /etc/patchbeacon/notifications.toml kopieren und gewünschte Kanäle auskommentieren. Jeder Kanal hat eine eindeutige ID, explizite Ereignistypen und optional host_keys zur Host-Filterung. Eine leere Host-Liste umfasst alle Hosts. Für einen anderen Empfänger eine neue Kanal-ID verwenden. Entfernte Kanäle versenden nicht mehr; offene Zustellungen bleiben gespeichert.

SMTP unterstützt verpflichtendes STARTTLS oder implizites TLS, optionale Anmeldung und eigene CA-Zertifikate. Pro Kanal einen Empfänger (auch Verteiler) verwenden. Mit language werden deutsche oder englische Betreff- und Textbezeichnungen gewählt. Passwörter werden ausschließlich aus geschützten lokalen Dateien gelesen, nicht in URLs oder TOML gespeichert. Ein explizit konfigurierter interner SMTP-Relay ist möglich.

Generische Webhooks versenden JSON über öffentliches HTTPS auf Port 443 ohne Redirects, mit DNS-Pinning auf öffentliche IPs und TLS-Hostnamenprüfung. Die Header X-PatchBeacon-Event und Idempotency-Key enthalten den stabilen Ereignisschlüssel; X-PatchBeacon-Signature enthält sha256= gefolgt vom hexadezimalen HMAC-SHA256 des exakten Request-Bodys. Der Empfänger muss den HMAC prüfen und anhand des Ereignisschlüssels deduplizieren. Eine zufällige, ausreichend starke gemeinsame Geheimnisdatei verwenden. Native Teams-/Slack-Integrationen und private Webhooks fehlen noch. Host-IDs, Paketversionen und CVE-Befunde werden ausdrücklich ausgewählten Empfängern übermittelt; vor externem Versand den Datenschutz prüfen.

Konfiguration und Zugangsdaten außerhalb von Git unter administrativer Kontrolle aufbewahren. Zugangsdaten müssen in absoluten lokalen Dateien ohne Symlink mit eingeschränkten Berechtigungen liegen (0600 oder geeignetes 0640). Ereignisdaten enthalten keine Geheimnisse.

Beim erstmaligen Anlegen eines Kanals werden nur neue Ereignisse versendet, sofern include_existing nicht vor der Registrierung auf true gesetzt wurde. Diese Einstellung wird zusammen mit der Kanal-ID gespeichert. Für historische Meldungen ausdrücklich vor dem ersten Dispatcher-Lauf aktivieren. Wenn kein Rückstau gewünscht ist, den Dispatcher vor den Host-Scans starten.

## Betrieb

Nach Neuinstallation des Python-Backends und Migration bis head:

```bash
sudo install -m 0644 /opt/patchbeacon/deploy/systemd/patchbeacon-notification.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now patchbeacon-notification.timer
```

Der Dienst prüft jede Minute die Versandwarteschlange. Manuell stehen mit konfigurierter Datenbank und Dienstbenutzer folgende Unterbefehle zur Verfügung:

```text
notification-list --host-key server-01
notification-dispatch --limit 100
```

Der Dispatcher legt für passende Ereignisse dauerhafte Zustellzeilen je Kanal an und bearbeitet standardmäßig höchstens 100 Versuche je Lauf (CLI: 1–500). Eine separate PostgreSQL-Advisory-Sperre verhindert überlappende Dispatcher. Nach Fehlern wird nach 1, 2, 4 und 8 Minuten erneut versucht. Nach fünf Versuchen erhält die Zustellung FAILED. Gespeichert werden nur Fehlerklassen, keine Remote-Fehlertexte oder Zugangsdaten. Entfernte oder herausgefilterte Kanäle versenden keine offenen Zustellungen, solange sie ausgeschlossen sind. Mit einer neuen Kanal-ID und include_existing=true lassen sich historische Ereignisse bewusst erneut versenden.

Der Versand kann bei Fehlern Duplikate erzeugen, etwa wenn der Prozess nach der Annahme durch den Empfänger, aber vor dem Speichern der Bestätigung abstürzt. SMTP nutzt eine stabile Message-ID, Webhooks einen stabilen Idempotenzschlüssel. SMTP-Annahme garantiert keine Zustellung ins Postfach. Automatisches Löschen der Historie und manuelles Wiederholen endgültig fehlgeschlagener Zustellungen fehlen noch.

Siehe [Host-Verwaltung](managed-hosts.md) und [Repository-Vertrauen](repository-trust.md).
