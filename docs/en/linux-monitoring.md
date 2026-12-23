# Linux monitoring (development preview)

Target scope: Debian, Ubuntu, openSUSE, SLES, RHEL, Fedora, Arch, Manjaro, Kali, Rocky Linux and AlmaLinux; release series first published from 2018 onward, including discontinued releases where data is available. RHEL 7.0–7.9 is an explicit exception to the 2018 cutoff. There is no CVE publication-year cutoff. See the [release matrix](supported-linux.md). Coverage depends on vendor archives and is not certified for every release.

## Data sources

- Debian and Arch: native public security tracker JSON; `sync-linux`; optional systemd timer every 30 minutes.
- Ubuntu, RHEL, openSUSE, SLES, Rocky and AlmaLinux: vendor OSV archive adapters; `sync-osv`; optional six-hour timer (bulk archives).
- Fedora: repository updateinfo, validated against repomd checksums; `sync-fedora --release 40 --arch x86_64 --archived` is an example, archive layout and availability vary. Select a repository explicitly with `--repo-url` when needed. No automatic release discovery or Fedora timer yet.
- Kali and Manjaro: inventory support and reference-only Debian/Arch candidates, never confirmed findings based solely on parent data. Kali requires an explicit Debian release for the reference cross-check.

OSV records with ambiguous package, product stream or CVE association remain UNKNOWN. Archived/EOL sources can be incomplete. Current feed observations do not reconstruct every historical revision.

## Usage

Apply the backend migration to head, reinstall the Python project in its virtual environment, then use `python -m patchbeacon --config /etc/patchbeacon/config.toml` followed by a subcommand:

```text
sync-linux
sync-osv
sync-fedora --release 40 --arch x86_64 --archived
scan-host --host server.example --user monitor --identity-file /secure/id_ed25519 --known-hosts /secure/known_hosts --host-key server-01
assess-host --snapshot-id 1
assess-host --snapshot-id 1 --evidence-file /secure/evidence.json
```

For Kali, specify an explicitly appropriate supported Debian release, e.g. `--upstream-release 13`; do not assume the release automatically. The actual snapshot ID is emitted when collecting inventory.

SSH is read-only, strict host key verification is mandatory. Do not use root; protect keys and provision the trusted host key independently. Package inventories stay local. No metadata refresh, installation or modification takes place on target hosts.

The evidence file is an operator-verified mapping of package ordinal to evidence, for example:

```json
{"0":{"origin_verified":true,"repository_checked":true,"source_candidate_scope_verified":true,"source_candidate_version":"1.0-2","verified_scopes":[]}}
```

Only assert facts actually verified for that snapshot. For binary rules use binary_candidate_version and binary_candidate_scope_verified. Product-stream-specific rules require the exact scope_key in verified_scopes. Candidate versions must match the source/binary kind. Repository and candidate observations are now collected automatically; definitive package provenance and live availability still require verified evidence. Scheduled host scans and stored assessment history are available; see [managed hosts](managed-hosts.md). Host-level kernel/livepatch assessment and conflict resolution are not implemented yet.

Results preserve each source's findings and cross-reference matching CSAF CVE IDs. CSAF references alone do not prove package applicability or an upstream fix. UNKNOWN and packages without rules are not evidence of safety. A verified fixed installed version is PATCHED relative to that rule, not a guarantee of overall system security. Repository availability means only a verified candidate meets the fix boundary, not that dependencies can be installed.

See [architecture](architecture.md). Vendor data remains subject to its own terms; consult the upstream data licenses before redistribution.

## Automatic repository inventory

Migrations 0007 and 0008 store configured repositories, cached candidate versions and installed-origin observations with each inventory snapshot. Run a fresh scan after upgrading. Inspect the results with:

```text
repositories --snapshot-id 1
assess-host --snapshot-id 1
```

APT supports .list and deb822 .sources files, effective cached sources, the policy-selected version and source-package metadata. DNF/YUM use cached repository queries; RHEL 7 also has a yum list fallback. Zypper uses the configured repository list and proposed updates in XML. Pacman resolves included configuration and reads local sync databases. Disabled and external repositories are recorded when detectable. Custom configurations, unavailable caches and inaccessible files may limit coverage. No packages are installed or repository refresh requested; native query utilities may create their own logs or transient cache/lock files. No root privileges are required for ordinary readable caches.

Repository URLs are stored as scheme/hostname/port plus path fingerprints; user information, full paths, queries and fragments are not persisted. No configured endpoint is fetched by the PatchBeacon collector. DISTRIBUTION_DOMAIN_HINT, EXTERNAL_OR_MIRROR and UNKNOWN_OR_LOCAL are descriptive only, not cryptographic trust labels. Recorded install origins and same-version cache matches are distinct evidence types.

For each applicable CVE rule, repository_intelligence reports cache evidence or the new live statuses described in [repository trust](repository-trust.md), including VERIFIED_PACKAGE_AVAILABLE. The first is only a numerical candidate match, not a confirmed fix or live download check. APT source rules compare source versions, not binary rebuild versions. Architecture, distro and release scope are checked; stream-specific rules and external packages require separate verification. The repository_update_candidates section also lists newer cached versions without a CVE association. An observation older than 24 hours is treated as old; a recent observation does not guarantee fresh upstream metadata. Do not equate NO_MATCH_IN_CACHE with no fix being available. The existing repository_fix field remains UNKNOWN unless operator-verified evidence supports a definitive result.

RHEL 7 standard maintenance ended June 30, 2024. Current limited ELS updates are available only for eligible subscribed RHEL 7.9 systems; PatchBeacon support does not extend vendor support.

Optional installed-file checks are available with scan-host --verify-installed LIMIT. See [repository trust](repository-trust.md) for private repositories, credentials and integrity limits.
