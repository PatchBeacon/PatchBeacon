# Linux monitoring (development preview)

Target scope: Debian, Ubuntu, openSUSE, SLES, RHEL, Fedora, Arch, Manjaro, Kali, Rocky Linux and AlmaLinux; release series first published from 2018 onward, including discontinued releases where data is available. There is no CVE publication-year cutoff. See the [release matrix](supported-linux.md). Coverage depends on vendor archives and is not certified for every release.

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

For Kali, add `--upstream-release sid` only if that reference is appropriate. The actual snapshot ID is emitted when collecting inventory.

SSH is read-only, strict host key verification is mandatory. Do not use root; protect keys and provision the trusted host key independently. Package inventories stay local. No metadata refresh, installation or modification takes place on target hosts.

The evidence file is an operator-verified mapping of package ordinal to evidence, for example:

```json
{"0":{"origin_verified":true,"repository_checked":true,"source_candidate_scope_verified":true,"source_candidate_version":"1.0-2","verified_scopes":[]}}
```

Only assert facts actually verified for that snapshot. For binary rules use binary_candidate_version and binary_candidate_scope_verified. Product-stream-specific rules require the exact scope_key in verified_scopes. Candidate versions must match the source/binary kind. Automatic origin and candidate collection, stored assessment history, scheduled host scans, host-level kernel/livepatch assessment and conflict resolution are not implemented yet.

Results preserve each source's findings and cross-reference matching CSAF CVE IDs. CSAF references alone do not prove package applicability or an upstream fix. UNKNOWN and packages without rules are not evidence of safety. A verified fixed installed version is PATCHED relative to that rule, not a guarantee of overall system security. Repository availability means only a verified candidate meets the fix boundary, not that dependencies can be installed.

See [architecture](architecture.md). Vendor data remains subject to its own terms; consult the upstream data licenses before redistribution.
