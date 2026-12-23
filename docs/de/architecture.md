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
