// UI strings; upstream technical evidence is intentionally unchanged.
export const strings = {
  "skip": [
    "Skip to content",
    "Zum Inhalt springen"
  ],
  "tagline": [
    "Linux security monitoring",
    "Linux-Sicherheitsmonitoring"
  ],
  "language": [
    "Language",
    "Sprache"
  ],
  "theme": [
    "Toggle theme",
    "Design wechseln"
  ],
  "logout": [
    "Sign out",
    "Abmelden"
  ],
  "welcome": [
    "Know what needs patching.",
    "Wissen, wo Updates nötig sind."
  ],
  "intro": [
    "Monitor Linux hosts, vulnerability evidence and trusted package availability from one place.",
    "Linux-Hosts, Schwachstellen und vertrauenswürdige Paketverfügbarkeit zentral überwachen."
  ],
  "onprem": [
    "Self-hosted. Agentless. Evidence-driven.",
    "Selbst gehostet. Agentenlos. Nachweisbasiert."
  ],
  "login": [
    "Sign in",
    "Anmelden"
  ],
  "login_hint": [
    "Use your local PatchBeacon account.",
    "Melde dich mit deinem lokalen PatchBeacon-Konto an."
  ],
  "username": [
    "Username",
    "Benutzername"
  ],
  "password": [
    "Password",
    "Passwort"
  ],
  "workspace": [
    "WORKSPACE",
    "ARBEITSBEREICH"
  ],
  "selfhosted": [
    "Self-hosted instance",
    "Selbst gehostete Instanz"
  ],
  "close": [
    "Close",
    "Schließen"
  ],
  "preview": [
    "Development preview — not a security guarantee.",
    "Entwicklungsvorschau – keine Sicherheitsgarantie."
  ],
  "dashboard": [
    "Overview",
    "Übersicht"
  ],
  "dashboard_desc": [
    "Latest observations from your monitored infrastructure.",
    "Letzte Beobachtungen deiner überwachten Infrastruktur."
  ],
  "hosts": [
    "Hosts",
    "Hosts"
  ],
  "hosts_desc": [
    "Manage monitored Linux systems and scan schedules.",
    "Linux-Systeme und Scan-Intervalle verwalten."
  ],
  "findings": [
    "CVE findings",
    "CVE-Befunde"
  ],
  "findings_desc": [
    "Search the latest stored findings across managed hosts.",
    "Letzte gespeicherte Befunde aller verwalteten Hosts durchsuchen."
  ],
  "repositories": [
    "Repositories",
    "Paketquellen"
  ],
  "repositories_desc": [
    "Inspect detected package sources and verified candidates by host.",
    "Erkannte Paketquellen und verifizierte Kandidaten pro Host prüfen."
  ],
  "notifications": [
    "Notifications",
    "Benachrichtigungen"
  ],
  "notifications_desc": [
    "Review security milestones and delivery attempts.",
    "Sicherheitsereignisse und Zustellversuche ansehen."
  ],
  "users": [
    "Users & roles",
    "Benutzer & Rollen"
  ],
  "users_desc": [
    "Manage local accounts and their instance-wide permissions.",
    "Lokale Konten und instanzweite Berechtigungen verwalten."
  ],
  "audit": [
    "Audit log",
    "Audit-Protokoll"
  ],
  "audit_desc": [
    "Administrative activity recorded by the backend.",
    "Vom Backend protokollierte administrative Aktionen."
  ],
  "account": [
    "My account",
    "Mein Konto"
  ],
  "account_desc": [
    "Session and password settings.",
    "Sitzungs- und Passworteinstellungen."
  ],
  "refresh": [
    "Refresh",
    "Aktualisieren"
  ],
  "loading": [
    "Loading…",
    "Wird geladen…"
  ],
  "empty": [
    "No records found.",
    "Keine Einträge gefunden."
  ],
  "previous": [
    "Previous",
    "Zurück"
  ],
  "next": [
    "Next",
    "Weiter"
  ],
  "page": [
    "Page",
    "Seite"
  ],
  "back": [
    "Back to hosts",
    "Zurück zu Hosts"
  ],
  "save": [
    "Save",
    "Speichern"
  ],
  "cancel": [
    "Cancel",
    "Abbrechen"
  ],
  "saved": [
    "Saved successfully.",
    "Erfolgreich gespeichert."
  ],
  "error_network": [
    "Cannot reach PatchBeacon. Check the API connection.",
    "PatchBeacon ist nicht erreichbar. API-Verbindung prüfen."
  ],
  "error_auth": [
    "Invalid credentials or expired session.",
    "Ungültige Zugangsdaten oder abgelaufene Sitzung."
  ],
  "error_forbidden": [
    "You do not have permission for this action.",
    "Keine Berechtigung für diese Aktion."
  ],
  "error_conflict": [
    "Conflicting change, busy resource or locally managed configuration.",
    "Konflikt, belegte Ressource oder lokal verwaltete Konfiguration."
  ],
  "error_invalid": [
    "Invalid input. Check the fields and local configuration.",
    "Ungültige Eingabe. Felder und lokale Konfiguration prüfen."
  ],
  "error_limit": [
    "Too many attempts. Try again later.",
    "Zu viele Versuche. Später erneut versuchen."
  ],
  "error_missing": [
    "Resource not found or no observation available.",
    "Ressource oder Beobachtung nicht vorhanden."
  ],
  "error_generic": [
    "Request failed.",
    "Anfrage fehlgeschlagen."
  ],
  "session_expired": [
    "Session ended. Please sign in again.",
    "Sitzung beendet. Bitte erneut anmelden."
  ],
  "total_hosts": [
    "Registered hosts",
    "Registrierte Hosts"
  ],
  "enabled_hosts": [
    "Enabled hosts",
    "Aktive Hosts"
  ],
  "running_hosts": [
    "Running scans",
    "Laufende Scans"
  ],
  "queued_hosts": [
    "Queued hosts",
    "Vorgemerkte Hosts"
  ],
  "failed_hosts": [
    "Failed scans",
    "Fehlgeschlagene Scans"
  ],
  "partial_hosts": [
    "Partial scans",
    "Unvollständige Scans"
  ],
  "never_assessed_hosts": [
    "Never assessed",
    "Nie bewertet"
  ],
  "vulnerable_rule_observations": [
    "Vulnerable observations",
    "Verwundbare Regelbefunde"
  ],
  "unknown_rule_observations": [
    "Unknown observations",
    "Ungeklärte Regelbefunde"
  ],
  "coverage": [
    "Scan coverage",
    "Scan-Abdeckung"
  ],
  "coverage_note": [
    "Latest stored rule observations, not unique CVEs or a current proof of safety. Missing or unknown findings are not evidence of remediation.",
    "Letzte gespeicherte Regelbefunde, keine eindeutigen CVEs oder aktueller Sicherheitsnachweis. Fehlende oder ungeklärte Befunde beweisen keine Behebung."
  ],
  "recent_hosts": [
    "Host status",
    "Host-Status"
  ],
  "recent_events": [
    "Recent events",
    "Letzte Ereignisse"
  ],
  "view_all": [
    "View all",
    "Alle ansehen"
  ],
  "host_key": [
    "Host ID",
    "Host-ID"
  ],
  "hostname": [
    "Hostname / IP",
    "Hostname / IP"
  ],
  "ssh_user": [
    "SSH user",
    "SSH-Benutzer"
  ],
  "port": [
    "SSH port",
    "SSH-Port"
  ],
  "interval": [
    "Interval (minutes)",
    "Intervall (Minuten)"
  ],
  "timeout": [
    "Timeout (seconds, optional)",
    "Timeout (Sekunden, optional)"
  ],
  "identity_file": [
    "SSH key alias",
    "SSH-Schlüsseldatei"
  ],
  "known_hosts": [
    "Known-hosts alias",
    "Known-hosts-Datei"
  ],
  "live_policy": [
    "Repository policy alias (optional)",
    "Repository-Richtlinie (optional)"
  ],
  "integrity_limit": [
    "Integrity check limit (optional)",
    "Integritätsprüflimit (optional)"
  ],
  "upstream_release": [
    "Kali Debian reference (optional)",
    "Kali-Debian-Referenz (optional)"
  ],
  "cache_only": [
    "Cache only (no live repository checks)",
    "Nur Cache (keine Live-Prüfung)"
  ],
  "host_hint": [
    "Use provisioned local basenames, not paths. Key files stay on the server. An empty timeout uses the scheduler default.",
    "Lokal bereitgestellte Dateinamen statt Pfade verwenden. Schlüssel bleiben auf dem Server. Leeres Timeout nutzt den Scheduler-Standard."
  ],
  "add_host": [
    "Add host",
    "Host hinzufügen"
  ],
  "edit_host": [
    "Edit host",
    "Host bearbeiten"
  ],
  "host_status": [
    "Scan status",
    "Scan-Status"
  ],
  "enabled": [
    "Enabled",
    "Aktiv"
  ],
  "disabled": [
    "Disabled",
    "Deaktiviert"
  ],
  "enable": [
    "Enable",
    "Aktivieren"
  ],
  "disable": [
    "Disable",
    "Deaktivieren"
  ],
  "scan": [
    "Request scan",
    "Scan anfordern"
  ],
  "scan_queued": [
    "Scan request queued.",
    "Scan-Anforderung vorgemerkt."
  ],
  "queued": [
    "Queued",
    "Vorgemerkt"
  ],
  "next_scan": [
    "Next scan",
    "Nächster Scan"
  ],
  "last_scan": [
    "Last scan",
    "Letzter Scan"
  ],
  "last_assessment": [
    "Last assessment",
    "Letzte Bewertung"
  ],
  "actions": [
    "Actions",
    "Aktionen"
  ],
  "detail": [
    "Details",
    "Details"
  ],
  "history": [
    "History",
    "Historie"
  ],
  "assessments": [
    "Assessments",
    "Bewertungen"
  ],
  "packages": [
    "Packages",
    "Pakete"
  ],
  "integrity": [
    "Installed integrity",
    "Installierte Integrität"
  ],
  "candidate": [
    "Candidate",
    "Kandidat"
  ],
  "candidates": [
    "Package candidates",
    "Paketkandidaten"
  ],
  "distribution": [
    "Distribution",
    "Distribution"
  ],
  "release": [
    "Release",
    "Release"
  ],
  "time": [
    "Time",
    "Zeit"
  ],
  "trigger": [
    "Trigger",
    "Auslöser"
  ],
  "stage": [
    "Stage",
    "Phase"
  ],
  "error_code": [
    "Error code",
    "Fehlercode"
  ],
  "snapshot": [
    "Snapshot",
    "Snapshot"
  ],
  "assessment": [
    "Assessment",
    "Bewertung"
  ],
  "status": [
    "Status",
    "Status"
  ],
  "package": [
    "Package",
    "Paket"
  ],
  "architecture": [
    "Architecture",
    "Architektur"
  ],
  "version": [
    "Version",
    "Version"
  ],
  "installed_version": [
    "Installed",
    "Installiert"
  ],
  "fixed_version": [
    "Fixed version",
    "Fix-Version"
  ],
  "repository_fix": [
    "Repository fix",
    "Repository-Fix"
  ],
  "source": [
    "Source",
    "Quelle"
  ],
  "vendor": [
    "Vendor",
    "Hersteller"
  ],
  "cve": [
    "CVE",
    "CVE"
  ],
  "cve_filter": [
    "CVE (optional)",
    "CVE (optional)"
  ],
  "host_filter": [
    "Host ID (optional)",
    "Host-ID (optional)"
  ],
  "all": [
    "All",
    "Alle"
  ],
  "filter": [
    "Filter",
    "Filtern"
  ],
  "clear": [
    "Clear",
    "Zurücksetzen"
  ],
  "advisories": [
    "CSAF advisories",
    "CSAF-Meldungen"
  ],
  "timeline": [
    "CVE timeline",
    "CVE-Verlauf"
  ],
  "rule": [
    "Rule evidence",
    "Regelnachweis"
  ],
  "raw": [
    "Technical details",
    "Technische Details"
  ],
  "no_snapshot": [
    "No completed inventory is available yet.",
    "Noch kein gespeichertes Inventar vorhanden."
  ],
  "no_assessment": [
    "No stored assessment is available yet.",
    "Noch keine gespeicherte Bewertung vorhanden."
  ],
  "mode": [
    "Scan mode",
    "Scan-Modus"
  ],
  "issues": [
    "Coverage issues",
    "Abdeckungslücken"
  ],
  "repo_id": [
    "Repository ID",
    "Repository-ID"
  ],
  "visibility": [
    "Visibility",
    "Sichtbarkeit"
  ],
  "endpoint": [
    "Endpoint",
    "Endpunkt"
  ],
  "index_status": [
    "Live index",
    "Live-Index"
  ],
  "trust": [
    "Trust",
    "Vertrauen"
  ],
  "artifact": [
    "Artifact",
    "Paketdatei"
  ],
  "availability": [
    "Availability",
    "Verfügbarkeit"
  ],
  "external": [
    "External",
    "Extern"
  ],
  "internal": [
    "Internal",
    "Intern"
  ],
  "unclassified": [
    "Unclassified",
    "Nicht klassifiziert"
  ],
  "origin_hint": [
    "Origin hint",
    "Herkunftshinweis"
  ],
  "repo_note": [
    "Repository signatures verify artifact integrity, not CVE applicability or target connectivity. Unknown sources are not automatically trusted.",
    "Repository-Signaturen belegen Paketintegrität, nicht CVE-Anwendbarkeit oder Erreichbarkeit vom Zielhost. Unbekannten Quellen wird nicht automatisch vertraut."
  ],
  "select_host": [
    "Select a host",
    "Host auswählen"
  ],
  "select_snapshot": [
    "Select a snapshot",
    "Snapshot auswählen"
  ],
  "kind": [
    "Event",
    "Ereignis"
  ],
  "delivery": [
    "Delivery",
    "Zustellung"
  ],
  "channel": [
    "Channel",
    "Kanal"
  ],
  "attempts": [
    "Attempts",
    "Versuche"
  ],
  "actor": [
    "Actor",
    "Akteur"
  ],
  "action": [
    "Action",
    "Aktion"
  ],
  "target": [
    "Target",
    "Ziel"
  ],
  "role": [
    "Role",
    "Rolle"
  ],
  "admin": [
    "Administrator",
    "Administrator"
  ],
  "operator": [
    "Operator",
    "Operator"
  ],
  "viewer": [
    "Viewer",
    "Leseberechtigt"
  ],
  "add_user": [
    "Add user",
    "Benutzer hinzufügen"
  ],
  "edit_user": [
    "Edit user",
    "Benutzer bearbeiten"
  ],
  "new_password": [
    "New password",
    "Neues Passwort"
  ],
  "old_password": [
    "Current password",
    "Aktuelles Passwort"
  ],
  "optional_password": [
    "New password (leave empty to keep)",
    "Neues Passwort (leer = beibehalten)"
  ],
  "password_hint": [
    "At least 12 characters. Role, password or account changes revoke existing sessions.",
    "Mindestens 12 Zeichen. Rollen-, Passwort- oder Kontoänderungen widerrufen bestehende Sitzungen."
  ],
  "change_password": [
    "Change password",
    "Passwort ändern"
  ],
  "password_changed": [
    "Password changed. Sign in again.",
    "Passwort geändert. Bitte erneut anmelden."
  ],
  "confirm_disable": [
    "Disable this host? History is retained.",
    "Diesen Host deaktivieren? Die Historie bleibt erhalten."
  ],
  "configuration": [
    "Configuration",
    "Konfiguration"
  ],
  "config_note": [
    "Trust keys and delivery credentials are provisioned locally by an administrator. This interface does not upload secrets or overwrite server configuration.",
    "Vertrauensschlüssel und Versandzugangsdaten werden lokal administrativ bereitgestellt. Diese Oberfläche lädt keine Geheimnisse hoch und überschreibt keine Serverkonfiguration."
  ],
  "policy_config": [
    "Repository policy template",
    "Repository-Richtlinienvorlage"
  ],
  "notification_config": [
    "Notification channel template",
    "Benachrichtigungskanal-Vorlage"
  ],
  "copy": [
    "Copy",
    "Kopieren"
  ],
  "download": [
    "Download TOML",
    "TOML herunterladen"
  ],
  "copied": [
    "Copied.",
    "Kopiert."
  ],
  "template_note": [
    "Review and merge the generated entry into the local configuration. This does not activate or replace any policy.",
    "Erzeugten Eintrag prüfen und in die lokale Konfiguration übernehmen. Dies aktiviert oder ersetzt keine Richtlinie."
  ],
  "base_url": [
    "HTTPS repository root",
    "HTTPS-Repository-Wurzel"
  ],
  "match_url": [
    "Configured endpoint",
    "Konfigurierter Endpunkt"
  ],
  "suite": [
    "Suite",
    "Suite"
  ],
  "component": [
    "Component",
    "Komponente"
  ],
  "keyring": [
    "Public signing key path",
    "Öffentlicher Signaturschlüsselpfad"
  ],
  "fingerprints": [
    "Primary fingerprints (comma-separated)",
    "Primäre Fingerabdrücke (kommagetrennt)"
  ],
  "allowed_cidrs": [
    "Approved private CIDRs",
    "Freigegebene private CIDRs"
  ],
  "ca_file": [
    "CA file (optional)",
    "CA-Datei (optional)"
  ],
  "auth_mode": [
    "Authentication",
    "Authentifizierung"
  ],
  "none": [
    "None",
    "Keine"
  ],
  "basic": [
    "Basic Auth",
    "Basic Auth"
  ],
  "bearer": [
    "Bearer token",
    "Bearer-Token"
  ],
  "password_file": [
    "Password file",
    "Passwortdatei"
  ],
  "token_file": [
    "Token file",
    "Tokendatei"
  ],
  "type": [
    "Type",
    "Typ"
  ],
  "smtp": [
    "Email (SMTP)",
    "E-Mail (SMTP)"
  ],
  "webhook": [
    "HTTPS webhook",
    "HTTPS-Webhook"
  ],
  "from": [
    "Sender",
    "Absender"
  ],
  "to": [
    "Recipient",
    "Empfänger"
  ],
  "secret_file": [
    "HMAC secret file",
    "HMAC-Geheimnisdatei"
  ],
  "events": [
    "Event types",
    "Ereignistypen"
  ],
  "include_existing": [
    "Include existing events",
    "Vorhandene Ereignisse einbeziehen"
  ],
  "channel_id": [
    "Channel ID",
    "Kanal-ID"
  ],
  "url": [
    "URL",
    "URL"
  ],
  "generate": [
    "Generate template",
    "Vorlage erzeugen"
  ],
  "policy_file": [
    "Local file: /etc/patchbeacon/repository-trust.toml",
    "Lokale Datei: /etc/patchbeacon/repository-trust.toml"
  ],
  "notification_file": [
    "Local file: /etc/patchbeacon/notifications.toml",
    "Lokale Datei: /etc/patchbeacon/notifications.toml"
  ],
  "VULNERABLE": [
    "Vulnerable",
    "Verwundbar"
  ],
  "PATCHED": [
    "Patched",
    "Behoben"
  ],
  "NOT_AFFECTED": [
    "Not affected",
    "Nicht betroffen"
  ],
  "UNKNOWN": [
    "Unknown",
    "Unbekannt"
  ],
  "RUNNING": [
    "Running",
    "Läuft"
  ],
  "FAILED": [
    "Failed",
    "Fehlgeschlagen"
  ],
  "PARTIAL": [
    "Partial",
    "Unvollständig"
  ],
  "COMPLETED": [
    "Completed",
    "Abgeschlossen"
  ],
  "ABANDONED": [
    "Abandoned",
    "Abgebrochen"
  ],
  "PENDING": [
    "Pending",
    "Ausstehend"
  ],
  "DELIVERED": [
    "Delivered",
    "Zugestellt"
  ],
  "VERIFIED": [
    "Verified",
    "Verifiziert"
  ],
  "REJECTED": [
    "Rejected",
    "Abgelehnt"
  ],
  "FETCHED": [
    "Fetched",
    "Abgerufen"
  ],
  "CVE_CANDIDATE": [
    "Possible CVE match",
    "Möglicher CVE-Treffer"
  ],
  "CSAF_VENDOR_FIX_REPORTED": [
    "Vendor fix reported",
    "Hersteller-Fix gemeldet"
  ],
  "DISTRO_FIX_REPORTED": [
    "Distribution fix reported",
    "Distributions-Fix gemeldet"
  ],
  "REPOSITORY_PACKAGE_VERIFIED": [
    "Repository package verified",
    "Repository-Paket verifiziert"
  ],
  "REPOSITORY_FIX_AVAILABLE": [
    "Applicable repository fix available",
    "Anwendbarer Repository-Fix verfügbar"
  ],
  "VERIFIED_PACKAGE_AVAILABLE": [
    "Verified package available",
    "Verifiziertes Paket verfügbar"
  ],
  "FIX_VERSION_IN_CACHE": [
    "Fix version in cache",
    "Fix-Version im Cache"
  ],
  "FIX_VERSION_IN_LIVE_INDEX": [
    "Fix version in live index",
    "Fix-Version im Live-Index"
  ],
  "NO_MATCH_IN_CACHE": [
    "No matching version in cache",
    "Keine passende Version im Cache"
  ],
  "AVAILABLE": [
    "Available",
    "Verfügbar"
  ],
  "NOT_OBSERVED": [
    "Not observed",
    "Nicht beobachtet"
  ],
  "OBSERVED": [
    "Observed",
    "Beobachtet"
  ],
  "NO_DIFFERENCES_REPORTED": [
    "No differences reported",
    "Keine Abweichungen gemeldet"
  ],
  "DIFFERENCE_OR_UNREADABLE": [
    "Difference or unreadable",
    "Abweichung oder nicht lesbar"
  ],
  "NOT_CHECKED": [
    "Not checked",
    "Nicht geprüft"
  ],
  "NOT_VERIFIED": [
    "Not verified",
    "Nicht verifiziert"
  ],
  "CHECK_ERROR": [
    "Check error",
    "Prüffehler"
  ],
  "DOWNLOADED": [
    "Downloaded",
    "Heruntergeladen"
  ],
  "NOT_FOUND": [
    "Not found",
    "Nicht gefunden"
  ],
  "ACCESS_DENIED": [
    "Access denied",
    "Zugriff verweigert"
  ],
  "cache_only_status": [
    "Cache only",
    "Nur Cache"
  ],
  "cache_and_live": [
    "Cache and live",
    "Cache und Live"
  ],
  "manual": [
    "Manual",
    "Manuell"
  ],
  "scheduled": [
    "Scheduled",
    "Automatisch"
  ],
  "not_scanned": [
    "Not scanned",
    "Nicht gescannt"
  ],
  "DISTRIBUTION_DOMAIN_HINT": [
    "Distribution domain hint",
    "Distributions-Domänenhinweis"
  ],
  "EXTERNAL_OR_MIRROR": [
    "External or mirror",
    "Extern oder Spiegel"
  ],
  "UNKNOWN_OR_LOCAL": [
    "Unknown or local",
    "Unbekannt oder lokal"
  ]
};
Object.assign(strings, {
  "max_artifacts": [
    "Maximum verified artifacts per scan",
    "Maximale verifizierte Paketdateien pro Scan"
  ],
  "builtin_docker": [
    "Built-in Docker trust",
    "Integriertes Docker-Vertrauen"
  ],
  "builtin_distribution": [
    "Built-in distribution trust",
    "Integriertes Distributionsvertrauen"
  ]
});

Object.assign(strings, {
  "repo_evidence": [
    "Repository evidence",
    "Repository-Nachweis"
  ],
  "smtp_port": [
    "SMTP port",
    "SMTP-Port"
  ],
  "smtp_host": [
    "SMTP server",
    "SMTP-Server"
  ],
  "client_cert": [
    "Client certificate (optional)",
    "Client-Zertifikat (optional)"
  ],
  "client_key": [
    "Client private key (optional)",
    "Privater Client-Schlüssel (optional)"
  ],
  "metadata_age": [
    "Maximum metadata age (days)",
    "Maximales Metadatenalter (Tage)"
  ],
  "pacman_db": [
    "Pacman database name (optional)",
    "Pacman-Datenbankname (optional)"
  ]
});

Object.assign(strings, {initial_password:["Change the initial password before using PatchBeacon.","Ändere das Initialpasswort, bevor du PatchBeacon verwendest."]});

Object.assign(strings, {
  password_length:["Choose a password with 12–256 characters.","Wähle ein Passwort mit 12–256 Zeichen."],
  password_default:["The initial password Administrator cannot be reused.","Das Initialpasswort Administrator darf nicht erneut verwendet werden."],
  password_unchanged:["The new password must differ from the current password.","Das neue Passwort muss sich vom aktuellen Passwort unterscheiden."],
  password_invalid:["Check the password fields (12–256 characters for the new password).","Prüfe die Passwortfelder (12–256 Zeichen für das neue Passwort)."],
  password_confirm:["Confirm new password","Neues Passwort bestätigen"],
  password_mismatch:["The new passwords do not match.","Die neuen Passwörter stimmen nicht überein."]
});

Object.assign(strings, {
  ssh_auth_method:["SSH authentication","SSH-Anmeldung"],
  ssh_key_auth:["SSH key","SSH-Schlüssel"],
  ssh_password_auth:["Password","Passwort"],
  ssh_password:["SSH password","SSH-Passwort"],
  ssh_fingerprint:["Verified host fingerprint (SHA256)","Verifizierter Host-Fingerabdruck (SHA256)"],
  ssh_probe:["Read host fingerprint","Host-Fingerabdruck abrufen"],
  ssh_observed:["Unverified observation:","Ungeprüfter Fingerabdruck:"],
  ssh_fingerprint_hint:["Compare the observed fingerprint independently with the target server (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub), then enter the verified SHA256 value. Never trust an unverified result.","Vergleiche den Fingerabdruck unabhängig mit dem Zielserver (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) und übertrage dann den verifizierten SHA256-Wert. Ungeprüfte Werte niemals übernehmen."],
  ssh_password_hint:["Passwords are encrypted at rest. Leave empty on edit to keep the current password for the same endpoint. HTTP transmits credentials unencrypted; use HTTPS in production.","Passwörter werden verschlüsselt gespeichert. Beim Bearbeiten leer lassen, um das Passwort für denselben Zielserver zu behalten. HTTP überträgt Zugangsdaten unverschlüsselt; produktiv HTTPS verwenden."],
  ssh_password_required:["Enter the SSH password for this host.","Gib das SSH-Passwort für diesen Host ein."]
});

Object.assign(strings, {
  catalog:["CVE catalogue","CVE-Katalog"],
  catalog_desc:["Browse all locally imported CVEs independently of monitored hosts.","Alle lokal importierten CVEs unabhängig von überwachten Hosts durchsuchen."],
  catalog_since:["Published since (inclusive, UTC)","Veröffentlicht seit (einschließlich, UTC)"],
  catalog_undated:["Include unknown dates","Auch unbekannte Datumswerte anzeigen"],
  catalog_note:["One row per CVE from imported CSAF advisories and current Linux feeds. Vulnerability release/disclosure dates take precedence; if absent, the earliest known advisory publication is explicitly marked as a fallback. Undated CVEs are shown without a date filter or if selected. This is not a complete worldwide CVE registry.","Eine Zeile pro CVE aus importierten CSAF-Meldungen und aktuellen Linux-Feeds. Das Veröffentlichungs-/Disclosure-Datum der Schwachstelle hat Vorrang; andernfalls wird die früheste bekannte Herstellerveröffentlichung ausdrücklich als Ersatzwert gekennzeichnet. CVEs ohne Datum erscheinen ohne Datumsfilter oder bei entsprechender Auswahl. Dies ist kein vollständiges weltweites CVE-Register."],
  catalog_title:["Title / description","Titel / Beschreibung"],
  catalog_date:["Publication date","Veröffentlichungsdatum"],
  catalog_date_kind:["Date source","Datumsquelle"],
  catalog_date_release:["Vulnerability release","Schwachstellenveröffentlichung"],
  catalog_date_advisory:["Advisory publication (fallback)","Herstellermeldung (Ersatzdatum)"],
  catalog_date_unknown:["Unknown","Unbekannt"],
  catalog_sources:["Sources","Quellen"],
  catalog_rules:["Linux rules","Linux-Regeln"],
  catalog_release:["Vulnerability release date","Veröffentlichung der Schwachstelle"],
  catalog_advisory_date:["Earliest known advisory date","Früheste bekannte Herstellermeldung"],
  catalog_total:["Matching CVEs","Passende CVEs"],
  catalog_total_unknown:["No results on this page","Keine Ergebnisse auf dieser Seite"],
  catalog_clear:["Clear filters","Filter zurücksetzen"],
  catalog_official:["Open official CVE record","Offiziellen CVE-Eintrag öffnen"],
  catalog_revision_limit:["Up to 100 imported CSAF revisions are shown; the count above refers to distinct advisories.","Bis zu 100 importierte CSAF-Revisionen werden angezeigt; die Anzahl oben bezeichnet unterschiedliche Meldungen."]
});

Object.assign(strings, {
  partial_reason:["Reason for incomplete scan","Grund für unvollständigen Scan"],
  partial_no_native_feed:["No native distribution feed supported","Kein eigener Distributionsfeed unterstützt"],
  partial_feed_missing:["Required vendor feed has not been imported","Benötigter Herstellerfeed fehlt"],
  partial_feed_release_missing:["Vendor feed has no rules for this release","Herstellerfeed enthält keine Regeln für diese Version"],
  partial_feed_stale:["Vendor feed not checked within 24 hours","Herstellerfeed seit über 24 Stunden nicht erfolgreich geprüft"],
  partial_unknown_findings:["Unresolved rule findings","Ungeklärte Regelbefunde"],
  partial_repository_missing:["No repository observation saved","Keine Paketquellen-Erfassung gespeichert"],
  partial_repository_issues:["Repository inventory issues","Probleme bei der Paketquellen-Erfassung"],
  partial_repository_unverified:["Live repository indexes not verified","Live-Paketquellen nicht verifiziert"],
  partial_historical_details_missing:["Historical details unavailable; rescan for diagnosis","Historische Details fehlen; erneut scannen"],
  finding_reason_unknown:["Unknown reason","Unbekannter Grund"],
  finding_reason_upstream_candidate_only:["Upstream candidate only","Nur Upstream-Kandidat"],
  finding_reason_vendor_feed_not_recently_checked:["Vendor feed stale","Herstellerfeed veraltet"],
  source_links:["Original source links","Originalquellen"],
  cert_links:["BSI / CERT-Bund advisories","BSI / CERT-Bund-Meldungen"],
  distro_links:["Distribution CVE entries","CVE-Einträge der Distributionen"],
  distro_advisory_links:["Distribution advisories","Distributionsmeldungen"],
  other_advisory_links:["Other CSAF advisories","Weitere CSAF-Meldungen"],
  source_csaf:["CSAF document","CSAF-Dokument"],
  matching_distro:["Rule distribution","Distribution der Regel"],
  no_source_links:["No imported link available","Kein importierter Link verfügbar"],
  source_links_note:["Links are based on imported associations. They do not prove that a particular host or package is affected; external pages may be unavailable.","Links basieren auf importierten Zuordnungen. Sie beweisen keine Betroffenheit eines bestimmten Hosts oder Pakets; externe Seiten können nicht erreichbar sein."]
});

Object.assign(strings, {
  finding_reason_distribution_scope_mismatch:["Distribution/release does not match rule","Distribution oder Release passt nicht zur Regel"],
  finding_reason_distribution_variant_mismatch:["Distribution variant does not match","Distributionsvariante stimmt nicht überein"],
  finding_reason_architecture_mismatch:["Architecture does not match","Architektur stimmt nicht überein"],
  finding_reason_unverified_vendor_product_stream:["Vendor product stream not verified","Hersteller-Produktstream nicht verifiziert"],
  finding_reason_unverified_package_or_advisory_scope:["Package origin or advisory scope not verified","Paketherkunft oder Geltungsbereich der Meldung nicht verifiziert"],
  finding_reason_unsupported_package_scope:["Unsupported package scope","Paket-Geltungsbereich nicht unterstützt"],
  finding_reason_package_scope_mismatch:["Package scope does not match","Paket-Geltungsbereich stimmt nicht überein"],
  finding_reason_vendor_status_unknown:["Vendor status unknown","Herstellerstatus unbekannt"],
  finding_reason_no_version_boundary:["No reliable affected/fixed version boundary","Keine verlässliche betroffene oder korrigierte Versionsgrenze"],
  finding_reason_outside_observed_affected_version:["Outside observed affected version","Außerhalb der beobachteten betroffenen Version"],
  finding_reason_version_comparison_failed:["Version comparison failed","Versionsvergleich fehlgeschlagen"]
});

Object.assign(strings, {
  version_match:["Vendor version check","Hersteller-Versionsabgleich"],
  FIX_NEEDED:["Fix missing (version match)","Fix fehlt (Versionsabgleich)"],
  FIX_MET:["Fix version reached","Fixversion erreicht"],
  VERSION_UNDETERMINED:["Not comparable","Nicht vergleichbar"],
  fix_needed_rule_observations:["Missing-fix rule observations","Regelbefunde mit fehlendem Fix"],
  fix_needed_cves:["CVEs with a missing fix","CVEs mit fehlendem Fix"],
  fix_needed_packages:["Packages below vendor fix","Pakete unter Hersteller-Fixversion"],
  updatable_packages:["Packages with newer observed versions","Pakete mit neuerer beobachteter Version"],
  version_assessed_hosts:["Hosts with version comparison","Hosts mit Versionsabgleich"],
  version_rescan:["Run a new scan to obtain the version comparison.","Für den Versionsabgleich einen neuen Scan starten."],
  version_match_note:["The version check compares matching distributor rules against the reported installed source/binary version. Missing fix is a potential finding; it does not prove package origin or product stream. Confirmed vulnerability and repository availability remain separate. The installed version column uses the source version for source-package rules.","Der Versionsabgleich vergleicht passende Distributionsregeln mit der gemeldeten installierten Quell-/Binärpaketversion. Ein fehlender Fix ist ein möglicher Befund, kein Nachweis der Paketherkunft oder des Produktstreams. Bestätigte Betroffenheit und Repository-Verfügbarkeit bleiben separat. Bei Quellpaketregeln zeigt die Versionsspalte die Quellpaketversion."]
});

Object.assign(strings, {
  scan_stage_storage_preflight:["Storage preflight","Speicherplatzprüfung"],
  scan_stage_inventory:["SSH and cached inventory","SSH und lokale Paketerfassung"],
  scan_stage_installed_integrity:["Installed-file integrity","Integrität installierter Dateien"],
  scan_stage_live_repositories:["Live repository verification","Live-Paketquellenprüfung"],
  scan_stage_persist_inventory:["Saving inventory","Inventar speichern"],
  scan_stage_assessment:["CVE version assessment","CVE-Versionsabgleich"],
  scan_stage_persist_assessment:["Saving assessment and events","Bewertung und Ereignisse speichern"],
  scan_stage_done:["Done","Abgeschlossen"],
  live_repository_timeout:["Live repository time budget exceeded; cached inventory retained","Zeitbudget der Live-Paketquellenprüfung überschritten; Cache-Inventar erhalten"],
  live_repository_worker_failed:["Live repository verification failed; cached inventory retained","Live-Paketquellenprüfung fehlgeschlagen; Cache-Inventar erhalten"],
  LIVE_CHECK_TIMEOUT:["Live check timed out","Live-Prüfung: Zeitüberschreitung"],
  LIVE_CHECK_ERROR:["Live check failed","Live-Prüfung fehlgeschlagen"],
  host_timeout:["Host scan time limit exceeded","Hostscan: Zeitüberschreitung"]
});

Object.assign(strings, {
  finding_view:["Finding visibility","Befundanzeige"],
  finding_view_open:["Open and unresolved","Offene und ungeklärte Befunde"],
  finding_view_actionable:["Fix missing / vulnerable","Fix fehlt / verwundbar"],
  finding_view_unresolved:["Unresolved only","Nur ungeklärte Befunde"],
  finding_view_resolved:["Fix reached / not affected","Fixversion erreicht / nicht betroffen"],
  finding_view_note:["The default view hides fixed-version matches and confirmed not-affected or patched observations, unless a positive vulnerability or missing-fix result conflicts. Unresolved observations remain visible. A version match alone does not prove package provenance. All observations remain in history.","Standardmäßig werden erreichte Fixversionen sowie bestätigte behobene oder nicht betroffene Befunde ausgeblendet, außer ein positiver Schwachstellen- oder fehlender Fix-Befund widerspricht. Ungeklärte Befunde bleiben sichtbar. Ein Versionsabgleich allein beweist keine Paketherkunft. Alle Befunde bleiben in der Historie."],
  finding_reason_no_fixed_version:["No usable fix version in imported rule; fix may be pending or scope unclear","Keine verwendbare Fixversion in der importierten Regel; Fix eventuell ausstehend oder Geltungsbereich unklar"],
  finding_reason_installed_version_below_vendor_fix:["Installed version below vendor fix","Installierte Version unter Hersteller-Fixversion"],
  finding_reason_installed_version_meets_vendor_fix:["Installed version meets vendor fix","Installierte Version erreicht Hersteller-Fixversion"],
  version_rescan_reason:["Detailed reason not saved; rescan","Detaillierter Grund nicht gespeichert; erneut scannen"]
});

Object.assign(strings, {
  finding_reason_installed_source_version_missing:["Installed source package version unavailable","Installierte Quellpaketversion fehlt"],
  finding_reason_installed_version_missing:["Installed binary package version unavailable","Installierte Binärpaketversion fehlt"]
});

Object.assign(strings, {
  distribution_repositories:["Distribution repositories","Distributionsquellen"],
  repo_classification_note:["Vendor-domain recognition is independent of signature checks. Unknown mirrors remain unclassified unless an explicit policy identifies them.","Herstellerdomains werden unabhängig von Signaturprüfungen erkannt. Unbekannte Mirrors bleiben ohne passende Richtlinie unklassifiziert."],
  REPO_LIVE_NOT_REQUESTED:["Live check not requested","Keine Live-Prüfung angefordert"],
  manual_trust:["Administrative trust","Vertrauen"],
  manual_trust_default:["Default policy","Standardeinstellung"],
  manual_trust_automatic:["Automatic","Automatisch"],
  manual_trust_trusted:["Trusted","Vertrauenswürdig"],
  manual_trust_untrusted:["Not trusted","Nicht vertrauenswürdig"],
  edit_repository_trust:["Change trust decision","Vertrauen ändern"],
  manual_trust_confirm:["I confirm this repository decision","Ich bestätige diese Vertrauensentscheidung"],
  manual_trust_note:["Repositories are trusted by default for cached version evidence, without a key. Administrators can reject or reaccept an identifiable source. This does not verify signatures, permit unsigned live downloads or prove installed-package provenance. Decisions are host- and configuration-specific, apply to new assessments and are audited. Rejected repositories are excluded from fix recommendations. Historical observations remain unchanged.","Paketquellen gelten standardmäßig ohne Schlüssel für Cache-Versionsnachweise als vertrauenswürdig. Administratoren können eindeutig identifizierbare Quellen ablehnen oder wieder zulassen. Dies bestätigt keine Signaturen, erlaubt keine unsignierten Live-Downloads und beweist keine installierte Paketherkunft. Entscheidungen gelten pro Host und Konfiguration bei neuen Bewertungen und werden protokolliert. Abgelehnte Quellen werden bei Fix-Empfehlungen ausgeschlossen. Historische Beobachtungen bleiben unverändert."],
  FIX_VERSION_IN_TRUSTED_CACHE:["Fix in trusted cache (default policy)","Fix im vertrauten Cache (Standardeinstellung)"],
  FIX_VERSION_IN_MANUALLY_TRUSTED_CACHE:["Fix in manually trusted cache","Fix im manuell vertrauten Cache"]
});

Object.assign(strings, {
  VENDOR_INVESTIGATING:["Needs evaluation","Hersteller prüft (Needs evaluation)"],
  NO_FIX_AVAILABLE:["No fix available","Kein Fix verfügbar"],
  FIX_DEFERRED:["Fix deferred","Fix zurückgestellt"],
  FIX_IN_PROGRESS:["Work in progress","Fix in Arbeit (Work in progress)"],
  WILL_NOT_FIX:["No fix planned","Kein Fix geplant"],
  VENDOR_STATUS_UNCLEAR:["Vendor status unclear","Herstellerstatus unklar"],
  finding_reason_vendor_investigating:["Vendor VEX reports investigation for the matching release, source version and channel","Hersteller-VEX meldet Prüfung für passendes Release, Quellversion und Kanal"],
  finding_reason_vendor_no_fix:["Vendor reports affected package without a usable released fix; host applicability remains separate","Hersteller meldet betroffenes Paket ohne verwendbaren veröffentlichten Fix; Host-Betroffenheit bleibt separat"],
  finding_reason_vendor_fix_deferred:["Vendor explicitly reports a deferred fix","Hersteller meldet ausdrücklich einen zurückgestellten Fix"],
  finding_reason_vendor_will_not_fix:["Vendor explicitly does not plan a fix","Hersteller plant ausdrücklich keine Korrektur"],
  finding_reason_vendor_fix_in_progress:["Vendor reports work on a fix or pending publication","Hersteller meldet laufende Korrektur oder ausstehende Veröffentlichung"],
  finding_reason_vendor_status_unavailable:["No usable fix boundary or matching detailed vendor status; not a technical comparison error","Keine verwendbare Fixgrenze oder passende detaillierte Herstellerbewertung; kein technischer Vergleichsfehler"]
});

Object.assign(strings, {
  finding_reason_vendor_status_conflict:["Conflicting matching vendor statements; applicability remains unresolved","Widersprüchliche passende Herstellerangaben; Betroffenheit bleibt ungeklärt"]
});

Object.assign(strings, {
  FIX_REQUIRES_UBUNTU_PRO:["Fix requires Ubuntu Pro","Fix erfordert Ubuntu Pro"],
  FIX_NEEDED_UBUNTU_PRO:["Fix missing (Ubuntu Pro)","Fix fehlt – Ubuntu Pro"],
  UBUNTU_STANDARD:["Ubuntu standard archive","Ubuntu-Standardarchiv"],
  UBUNTU_ESM_APPS:["Ubuntu Pro – ESM Apps","Ubuntu Pro – ESM Apps"],
  UBUNTU_ESM_INFRA:["Ubuntu Pro – ESM Infra","Ubuntu Pro – ESM Infra"],
  UBUNTU_PRO:["Ubuntu Pro","Ubuntu Pro"],
  UBUNTU_PRO_FIPS:["Ubuntu Pro – FIPS","Ubuntu Pro – FIPS"],
  UBUNTU_PRO_REALTIME:["Ubuntu Pro – Real-time kernel","Ubuntu Pro – Echtzeitkernel"],
  fix_channel:["Required update channel","Benötigter Updatekanal"],
  fix_channel_observation:["Channel configuration observed","Beobachtete Kanalkonfiguration"],
  fix_channel_seen:["Matching enabled repository observed; subscription access not verified","Passende aktivierte Paketquelle beobachtet; Abonnementzugang nicht verifiziert"],
  fix_channel_not_seen:["No matching enabled trusted channel observed; subscription status unknown","Kein passender aktivierter vertrauenswürdiger Kanal beobachtet; Abonnementstatus unbekannt"],
  finding_reason_ubuntu_pro_fix_channel_required:["This vendor fix is published through Ubuntu Pro; no matching enabled-channel fix candidate was observed","Diese Hersteller-Fixversion wird über Ubuntu Pro bereitgestellt; kein passender Fix-Kandidat aus einem aktivierten Kanal beobachtet"],
  finding_reason_ubuntu_pro_matching_candidate_observed:["A matching fix version was observed in the required Ubuntu Pro channel; entitlement and installation feasibility remain unverified","Passende Fixversion im benötigten Ubuntu-Pro-Kanal beobachtet; Zugangsberechtigung und Installierbarkeit bleiben ungeprüft"],
  finding_reason_ubuntu_pro_installed_stream_unconfirmed:["A higher ordinary version does not prove that the Pro fix is included; installed product stream not confirmed","Eine höhere reguläre Version belegt den Pro-Fix nicht; installierter Produktkanal unbestätigt"],
  pro_fix_needed_cves:["CVEs with a missing Ubuntu Pro fix","CVEs mit fehlendem Ubuntu-Pro-Fix"]
});

Object.assign(strings, {
  finding_reason_vendor_fix_in_progress_reference_version:["Vendor is working on a fix for this source package, release and channel. The statement refers to the publisher's reference version; applicability to the installed version is unconfirmed.","Der Hersteller arbeitet an einem Fix für dieses Quellpaket, Release und diesen Kanal. Die Meldung bezieht sich auf die Referenzversion des Herstellers; die Betroffenheit der installierten Version bleibt unbestätigt."]
});

Object.assign(strings, {
  finding_reason_vendor_status_reference_version:["The displayed vendor status applies to the matching source package, release and channel at the publisher's reference version. Applicability to the installed version is unconfirmed.","Der angezeigte Herstellerstatus gilt für das passende Quellpaket, Release und den Kanal der Hersteller-Referenzversion. Die Betroffenheit der installierten Version bleibt unbestätigt."],
  finding_reason_vendor_vex_feed_missing:["Ubuntu VEX status feed has not been imported successfully; synchronize vex-ubuntu","Ubuntu-VEX-Statusfeed wurde noch nicht erfolgreich importiert; vex-ubuntu synchronisieren"],
  finding_reason_vendor_vex_feed_stale:["Ubuntu VEX status feed is stale; synchronize vex-ubuntu","Ubuntu-VEX-Statusfeed ist veraltet; vex-ubuntu synchronisieren"],
  finding_reason_vendor_vex_no_matching_statement:["No matching current Ubuntu VEX statement for this source package, release, version and channel","Keine passende aktuelle Ubuntu-VEX-Aussage für Quellpaket, Release, Version und Kanal"]
});

Object.assign(strings, {
  StorageLimitReached:["Scan stopped: storage reserve or database limit reached","Scan gestoppt: Speicherreserve oder Datenbanklimit erreicht"]
});

Object.assign(strings, {
  OK_WITH_LIMITATIONS:["OK – with limitations","OK – mit Einschränkungen"],
  limited_hosts:["OK with limitations","OK mit Einschränkungen"],
  limitations:["Scan limitations","Scan-Einschränkungen"],
  partial_reason:["Scan notes","Hinweise zum Scan"],
  partial_known_limitations:["Known limitations","Bekannte Einschränkungen"],
  partial_regular_fixes_pending:["Regular fixes still pending","Reguläre Fixes stehen noch aus"],
  known_limitations_note:["Scan finished. Vendor states and conditional version checks are available; product stream and package provenance are not verified. Open CVEs remain visible.","Scan abgeschlossen. Herstellerstatus und bedingte Versionsabgleiche liegen vor; Produktstream und Paketherkunft sind nicht verifiziert. Offene CVEs bleiben sichtbar."],
  coverage_limitations_note:["Known conditional results are counted separately from unresolved findings. See scan notes for details.","Bekannte bedingte Befunde werden von tatsächlich ungeklärten Befunden getrennt. Details stehen in den Scan-Hinweisen."],
  limitation_details:["Show rule observations","Regelbefunde anzeigen"],
  known_limitation_total:["Conditional rule observations","Bedingte Regelbefunde"],
  cve_count_unit:["CVEs","CVEs"],
  rule_count_unit:["rules","Regeln"]
});
