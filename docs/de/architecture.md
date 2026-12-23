# Backend-Architektur

[English](../en/architecture.md)

PatchBeacon trennt Provider-Ermittlung, HTTP-Transport, Dokumentauflistung, Validierung, Integritätsprüfung und PostgreSQL-Persistenz. Der Importer wird einmalig per CLI ausgeführt und über systemd geplant. Die spätere Webanwendung erhält eine eigene API und Sprachressourcen. Englisch ist die Standardsprache, Deutsch eine getrennte Übersetzung.

## Import

1. Direkte BSI-CERT-Bund-Provider-Metadaten und die BSI-Aggregator-Liste abrufen.
2. Öffentliche ROLIE-Feeds und Verzeichnisindizes auswerten.
3. Veröffentlichte Änderungsmarker und HTTP-Validatoren vergleichen. Jedes Dokument spätestens nach sieben Tagen erfolgreichem Betrieb erneut herunterladen, um nicht gemeldete Änderungen zu erkennen.
4. Verfügbare sichere Prüfsummen und OpenPGP-Signaturen prüfen; bei als vertrauenswürdig deklarierten Providern beide verlangen. Das unterstützte CSAF-Schema validieren.
5. Jede neue Revision und ihre CVE-Daten in einer Transaktion speichern. Den Quellcache erst nach erfolgreicher Validierung und Speicherung aktualisieren.

Eine Sicherheitsmeldung wird derzeit durch die Provider-Metadaten-URL und Tracking-ID identifiziert. Revisionen werden anhand des SHA-256-Hashes der Originalbytes dedupliziert. Provider-Aliasse und Mirrors werden noch nicht zu einer einzigen Identität zusammengeführt. JSONB erhält die strukturierte Information, BYTEA die unveränderten heruntergeladenen Bytes. Bereits beim Provider entfernte Revisionen können nicht rekonstruiert werden.

## Datenbank

- providers: Metadaten-URL und Herausgebername.
- advisories: stabile Identität innerhalb eines Providers.
- advisory_revisions: Version, Veröffentlichungs- und Importzeit, SHA-256, vollständiges JSON, Originalbytes und verfügbare kryptografische Nachweise.
- revision_vulnerabilities: CVE-IDs und vollständige Schwachstellenobjekte je Revision.
- document_sync_state: HTTP-Validatoren und Zeitpunkt der erfolgreichen Prüfung.
- sync_runs: Laufstatus, Start-/Endzeit und Zähler.

## Sicherheitsmodell

Heruntergeladene Dokumente sind nicht vertrauenswürdige Eingaben. Eingebettete Inhalte dürfen niemals ausgeführt oder als ungefiltertes HTML dargestellt werden. Unterstützt werden öffentliche WHITE/CLEAR-Feeds und nicht gekennzeichnete öffentliche Verzeichnisse; explizit eingeschränkte Dokumente werden abgelehnt. HTTPS-Abrufe binden DNS-Ergebnisse an öffentliche IP-Adressen, behalten den ursprünglichen TLS-Hostnamen und verweigern private Ziele sowie übergroße Antworten. Eine ausgehende Firewall dient als zusätzliche Absicherung. Derzeit werden die über HTTPS-Metadaten bekanntgegebenen OpenPGP-Fingerabdrücke verwendet; unabhängiges Fingerprint-Pinning und vollständige semantische CSAF-Konformität fehlen noch. Eine unsignierte Revision gilt nicht als kryptografisch verifiziert.

## Betrieb

Der Import benötigt keinen Apache-Webserver. Apache ist für das spätere Webfrontend vorgesehen. PostgreSQL kann lokal oder auf einem separaten Server betrieben werden. Der systemd-Dienst verwendet einen unprivilegierten Benutzer, der Timer startet alle 30 Minuten. Eine PostgreSQL-Advisory-Sperre verhindert überlappende Läufe.

## Normalisierte Advisory-Daten

Die Migrationen 0004 und 0005 leiten relationale Tabellen aus sämtlichen gespeicherten Revisionen ab, einschließlich älterer Revisionen. Original-JSON und Originalbytes bleiben unverändert. Produkte behalten ihre Hierarchie und CSAF-2.0-Beziehungen beziehungsweise CSAF-2.1-Produktpfade. Die indizierte Tabelle revision_product_identifiers enthält sämtliche CPE- und PURL-Kennungen (auch mehrere PURLs bei CSAF 2.1). Produkt-IDs sind dokumentlokal und müssen immer zusammen mit revision_id verknüpft werden.

Produktstatus, CVSS-v2/v3/v4-Bewertungen und Remediations behalten ihre Schwachstellenzuordnung und ihren Produktbezug. Die View revision_remediation_products löst explizit genannte Produktgruppen auf und vermeidet doppelte Zuordnungen; fehlende oder nicht auflösbare Zielangaben werden nicht pauschal allen Produkten zugeordnet. Die View latest_advisory_revisions wählt nach Veröffentlichungsdatum, anschließend Importzeit und Revisions-ID. Eine verspätet eintreffende ältere Revision verdrängt damit keine neuere. Dies ist eine deterministische Auswahlregel, keine globale CVE-Schweregradbewertung.

Beispiel: als betroffen gemeldete Produkte in der jeweils neuesten Revision:

```sql
SELECT v.cve_id, p.name, s.status
FROM latest_advisory_revisions l
JOIN revision_product_statuses s ON s.revision_id = l.revision_id
JOIN revision_vulnerabilities v ON v.revision_id = s.revision_id
  AND v.ordinal = s.vulnerability_ordinal
JOIN revision_products p ON p.revision_id = s.revision_id
  AND p.product_id = s.product_id
WHERE s.status = 'known_affected';
```

Eine vendor_fix-Remediation ist eine Aussage des Herausgebers, kein Nachweis dafür, dass ein Paket in einem bestimmten Linux-Repository verfügbar oder auf einem Host installiert ist. Paketmanager-spezifische Versionsvergleiche und die Zuordnung zu Hosts und Repositories sind als separate Komponenten implementiert. Nicht-CVSS-Metriken bleiben im Originaldokument erhalten.

## Repository Intelligence

Host-Snapshots enthalten jetzt Repository-Scans, konfigurierte Quellen und Kandidaten aus dem Cache. Die Migrationen 0007/0008 speichern diese Beobachtungen unabhängig von CSAF und Herstellerdaten. Die Repository-Intelligence-Auswertung vergleicht paketmanagerspezifische Kandidaten mit CVE-Fixgrenzen, leitet aber weder die Betroffenheit eines Fremdpakets noch ein Live-Update allein aus einer passenden Cache-Version ab. Siehe [Linux-Monitoring](linux-monitoring.md).

Die Live-Repository-Prüfung ergänzt unabhängige gepinnte Signaturschlüssel, signierte Indexprüfung und Paketdownload-Nachweise zu demselben Snapshot. Siehe [Repository-Vertrauen](repository-trust.md).

## Host-Planung und Befundhistorie

Migration 0010 ergänzt stabile Host-IDs, Scan-Lebenszyklen und fortgeschriebene Befundbeobachtungen. Eine Batch-Session-Advisory-Sperre koordiniert den systemd-Scheduler; ein begrenzter Worker-Pool und unabhängige Host-Sperren koordinieren parallele verwaltete Scans und Konfigurationsänderungen. Eine Repeatable-Read-Bewertung erfasst konkrete Feed-Revisionen und Regelinhalte; Scan-Abschluss und Befunde werden gemeinsam gespeichert. Unterbrochene Worker werden im nächsten Scheduler-Lauf erkannt. Siehe [Host-Verwaltung](managed-hosts.md).

## Notification Engine

Migration 0011 ergänzt deduplizierte Ereignisse, Kanalregistrierung und eine dauerhafte Versandwarteschlange. Verwalteter Scan-Abschluss und Ereignisse werden gemeinsam gespeichert; ein separater systemd-Dispatcher versendet aktivierte TLS-SMTP- oder signierte HTTPS-Webhook-Benachrichtigungen mit begrenzten Wiederholungsversuchen. Siehe [Benachrichtigungen](notifications.md).

## API und überwachte Worker-Prozesse

Migration 0012 ergänzt optionale Host-Timeouts, persistente Scan-Anforderungen, lokale Benutzer, gehashte Sitzungen, Anmeldelimits und administrative Audit-Einträge. Der Scheduler überwacht eigene Linux-Prozessgruppen mit einem Standard-Timeout von 600 Sekunden pro Host. FastAPI stellt versionierte JSON-Routen mit instanzweiten Admin-/Operator-/Viewer-Rollen bereit; Uvicorn lauscht nur auf Loopback hinter Apache HTTPS. API-Anfragen planen Scans ein, statt selbst SSH auszuführen. Siehe [REST-API](rest-api.md).

## Natives Frontend

Das statische HTML-/CSS-/JavaScript-Modulfrontend läuft über Apache auf derselben HTTPS-Origin wie /api/v1. Sprach- und Designwechsel benötigen keinen Build-Dienst. Bearer-Sitzungen bleiben ausschließlich im Browser-Arbeitsspeicher. API-RBAC bleibt maßgeblich. Siehe [Weboberfläche](web-interface.md).
