# Notifications

[Deutsch](../de/notifications.md)

Requires schema migration 0011. Notification events are recorded in the same PostgreSQL transaction as a managed assessment and its scan completion. Network delivery is independent: an unavailable mail server never blocks host scanning. No destination is enabled by default.

## Event types

Choose which milestones each channel should receive independently.

| Event | Meaning |
|---|---|
| CVE_CANDIDATE | Possible package/CVE association; not confirmed vulnerable |
| VULNERABLE | Vendor rule and verified scope/provenance establish a vulnerable installed version |
| CSAF_VENDOR_FIX_REPORTED | A correlated CSAF advisory contains a vendor_fix remediation; product applicability is unverified |
| DISTRO_FIX_REPORTED | A scoped distribution rule reports a fixed version above the installed version |
| REPOSITORY_PACKAGE_VERIFIED | A matching newer artifact from a configured enabled source was downloaded and verified; signature alone does not establish CVE remediation |
| REPOSITORY_FIX_AVAILABLE | A confirmed vulnerable finding has a separately verified applicable repository fix |
| PATCHED | A previously confirmed vulnerable rule now reports PATCHED; no conflicting VULNERABLE observation for the same package/CVE in the current assessment |

CSAF publisher fixes, distribution fixes, signed package availability and confirmed repository fixes are separate milestones. Do not equate any of them automatically. UNKNOWN, stale feeds, missing findings and failed scans never imply resolution. Scheduled scans do not invent installed provenance or vendor product-stream proof, so confirmed events may require verified evidence. The first six types can be selected individually. PATCHED refers to a finding, not the entire host.

Events are generated after a managed scan, not immediately on feed ingestion. By default an ad-hoc reassessment is historical only. An administrator may explicitly add events for the latest inventory of a registered host:

```text
assess-host --snapshot-id 1 --evidence-file /etc/patchbeacon/evidence.json --store --notify
```

Only supply independently verified, current per-snapshot evidence.

Events are deduplicated by host, CVE, package, architecture, vendor source, rule scope, event type and (where appropriate) fix/candidate version or advisory identity. Repeated scans do not generate the same milestone again. A new fix/candidate version can generate another event. This initial milestone ledger is not a full incident lifecycle: a recurrence of the same previously reported vulnerability or a later advisory revision with the same identity does not generate another identical milestone automatically.

## Configure channels

Copy [notifications.example.toml](../../config/notifications.example.toml) to /etc/patchbeacon/notifications.toml and uncomment the desired channels. Each channel has a unique ID, explicit event list and optional host_keys filter. An empty host list matches all hosts. Use a new channel ID for a different destination, not an existing ID. A removed channel stops sending; pending events remain in the database.

SMTP supports mandatory STARTTLS or implicit TLS, optional authentication and a custom CA certificate. Use one recipient per channel (a mailing list is also possible). English or German subject/body labels are selected with language. Passwords are read from protected local files, never passed in URLs or embedded in the TOML. SMTP may target an explicitly configured internal relay.

Generic webhooks send JSON via public HTTPS on port 443, with no redirects, public-IP DNS pinning and TLS hostname verification. They send X-PatchBeacon-Event and Idempotency-Key headers with the stable event key and X-PatchBeacon-Signature containing sha256= followed by the hex HMAC-SHA256 of the exact request body. Configure the receiving service to verify the HMAC and deduplicate by event key. The secret file must contain a high-entropy shared secret. Native Teams/Slack integrations and private webhooks are not implemented. Host identifiers, package versions and CVE findings will be disclosed to explicitly selected recipients; review data handling before enabling an external channel.

Keep configuration and credential files under administrator control, outside Git. Credential files must be absolute, non-symlink files with restricted permissions (0600 or suitable 0640). No secret bytes are stored in event payloads.

On first enrollment a channel sends only newly recorded events, unless include_existing=true is set before enrollment. This setting is persisted with the channel ID. To receive existing milestones, explicitly opt in before the first dispatcher run. Enable the dispatcher before scans if historical backlog is not desired.

## Operation

After reinstalling the backend and migrating to head:

```bash
sudo install -m 0644 /opt/patchbeacon/deploy/systemd/patchbeacon-notification.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now patchbeacon-notification.timer
```

The service checks the delivery queue every minute. It can also be run manually with the usual configured database and service account:

```text
notification-list --host-key server-01
notification-dispatch --limit 100
```

The dispatcher enrolls matching events into durable per-channel delivery rows and processes at most 100 attempts per invocation by default (1–500 configurable on the CLI). A separate PostgreSQL advisory lock prevents overlapping dispatchers. Failure delays are 1, 2, 4 and 8 minutes before the fifth attempt; after five attempts the row becomes FAILED. Only error classes are persisted, never remote error bodies or credentials. Removing or filtering a channel stops pending deliveries from being sent while excluded. A new channel can deliberately replay historical events using include_existing=true.

Delivery is at least once within retry limits, not exactly once. A crash after a remote server accepts a message but before the success transaction may cause a duplicate. SMTP uses a stable Message-ID, webhooks a stable idempotency key. SMTP acceptance does not guarantee inbox delivery. There is no automatic history pruning or final-failure replay command yet.

See [managed hosts](managed-hosts.md) and [repository trust](repository-trust.md).
