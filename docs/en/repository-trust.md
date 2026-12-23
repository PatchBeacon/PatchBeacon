# Live repository verification and trust

[Deutsch](../de/repository-trust.md)

PatchBeacon observes repository configuration and cached package data over strict SSH, then checks approved public and explicitly approved private HTTPS repositories from the collector. No production target is updated, no package is installed, and no repository credential or private URL is copied to the collector. The collector downloads metadata and selected artifacts over HTTPS; the repository may observe the requested artifact names. Downloaded packages are parsed and verified, never executed.

## Automatic trust enrollment

The reviewed catalog recognizes known Docker repository roots for Debian, Ubuntu and supported RPM families, and official Debian 11–13 and Ubuntu archive roots with recognized suites. It uses pinned full primary OpenPGP fingerprints and fetches the public keys over HTTPS. A new arbitrary repository is discovered but is not contacted or automatically trusted. A compromised target cannot add trust anchors.

For other public repositories copy [repository-trust.example.toml](../../config/repository-trust.example.toml) to /etc/patchbeacon/repository-trust.toml. Protect the file and local public key files from untrusted writers. Use `repositories --snapshot-id ID` to find the repository ID, and independently verify the publisher's fingerprint before approving it. Match the exact distribution, release, repository ID, configured endpoint and (APT) suite/component/architecture. Use the actual expanded HTTPS mirror root; a configured metalink URL is not the package root. The key may be a local absolute public key file or an explicitly approved HTTPS key_url with pinned full fingerprints. Key rotations require independent review. An explicit matching policy takes precedence over built-in policies.

Live checks run automatically during scan-host unless --cache-only is supplied. The default policy uses the built-in catalog; set builtin_docker=false or builtin_distribution=false to disable those categories. The optional --live-policy points to another local policy file. The default artifact budget is 20 per scan (0–50 configurable), each artifact is at most 64 MiB, and at most 64 repository roots are queried. An unchecked package is not classified as verified. RPM verification requires rpm and rpmkeys on the collector; GnuPG is required for all families.

## Verification chain

- APT: pinned InRelease signature, suite/architecture/component, signed date and Valid-Until when present, SHA-256 index digest, package SHA-256 and size, package control identity (including source name/version when available). No maintainer scripts are executed. Detached Release.gpg-only repositories are also supported when InRelease is absent.
- RPM: signed repomd.xml when published, primary index checksum, package checksum and size, strong RPM signature and payload digest with an isolated RPM database, and exact RPM header NEVRA identity. An unsigned index remains explicitly unsigned even if a package signature verifies.
- Pacman: signed database when published, package digest, size, detached or embedded OpenPGP signature with pinned packager fingerprint, and .PKGINFO identity. Arch/Manjaro web-of-trust key rotation is not automatically enrolled; explicit approved keys are required.

## Interpretation

| Field | Meaning |
|---|---|
| FIX_VERSION_IN_CACHE | Cached version reaches a vendor fix threshold |
| FIX_VERSION_IN_LIVE_INDEX | Live index contains a matching version; artifact not verified |
| VERIFIED_PACKAGE_AVAILABLE | The configured enabled source has a matching version and verified downloaded artifact |
| NO_MATCH_IN_CACHE | No observed version reached the threshold |
| UNKNOWN | No adequate evidence |

Artifact availability (DOWNLOADED, NOT_FOUND, ACCESS_DENIED, NETWORK_OR_LIMIT_ERROR, SIZE_LIMIT, NOT_CHECKED) and cryptographic trust (VERIFIED, REJECTED, UNKNOWN) are separate. Signed packages do not establish that a CVE is fixed, that installed files match an authentic package, or that dependencies can be installed. Vendor product stream/provenance checks remain separate. A collector-side download is not proof of target-side connectivity. RPM/Pacman metadata may lack a signed freshness timestamp; retrieval time alone is not anti-rollback protection.

Private repositories use a separate TLS-verified, origin- and path-scoped transport with explicit RFC1918/ULA CIDRs and no redirects. Public-client SSRF protections are not bypassed. Authenticated public repositories and target-side connectivity checks are not yet implemented. Unknown, unsupported or failed checks remain visible; absence of evidence is not safety.

## Testing

[Host matrix workflow](../../.github/workflows/host-matrix.yml) uses a native Ubuntu 24.04 GitHub Actions VM and disposable distribution containers, with actual OpenSSH connections and native package managers. These are not separate physical servers and do not certify every historical release or architecture. Public Docker DEB/RPM and Arch Pacman downloads are tested separately. The RHEL 7 UBI image lacks OpenSSH dependencies in its public repositories; run the SSH smoke test on an authorized RHEL 7 system with OpenSSH already installed. No subscriptions or real production credentials are included.

For an authorized lab host with a non-root account and independently verified host key:

```bash
python backend/tests/ssh_lab_smoke.py --host lab.example --port 22 \
  --user monitor --key /secure/key --known-hosts /secure/known_hosts \
  --distribution rhel
```

See [Linux monitoring](linux-monitoring.md) and [supported releases](supported-linux.md).

## Separate external and internal trust configuration

Use `[[external_repositories]]` for public sources and `[[internal_repositories]]` for private sources in /etc/patchbeacon/repository-trust.toml. The legacy `[[repositories]]` section remains an external alias. Every entry pins its own signing fingerprint(s). For internal entries a local public key file and explicit allowed_cidrs are mandatory. Use narrow CIDRs (ideally a single approved IP). Optional host_keys restrict the policy to named inventory hosts. An unmatched policy never grants network access.

Internal entries support HTTPS on a configured port, a private CA via ca_file, auth=none/basic/bearer (password_file or token_file for credentials), and optional client_cert/client_key for mTLS. The credentials are read from absolute local files with restricted permissions, never from target-supplied URLs. Keep the policy, keys and credentials under administrator control, outside the Git repository. The internal transport rejects redirects, DNS answers outside the approved CIDRs, loopback/link-local addresses and requests outside the approved origin/path. Use a separate policy per repository root. HTTP-only sources and arbitrary public authenticated repositories are not supported.

See [the example configuration](../../config/repository-trust.example.toml). Before a scan, validate the configuration and local key material without connecting to any remote service:

```bash
python -m patchbeacon check-repository-policy --policy /etc/patchbeacon/repository-trust.toml
```

A remote public key URL is not fetched by this offline check. Actual signatures are verified during scans.

## Installed file integrity

Add `--verify-installed 100` to scan-host to check up to 100 installed package entries (allowed range 1–1000; opt-in). The native commands are dpkg --verify, rpm -V --noscripts --nodeps, or pacman -Qkk. Migration 0009 stores results with the snapshot; repositories and assess-host expose them. No raw file paths are retained, only package identity, status and diagnostic line counts. NO_DIFFERENCES_REPORTED means the local package manager did not report discrepancies, not that every file was cryptographically verified. DIFFERENCE_OR_UNREADABLE may reflect normal configuration changes or permission limitations; UNKNOWN covers unavailable or ambiguous checks. No privileged account, installation or verification scripts are used. A compromised local package database is not a trusted attestation source. The limit controls scan duration; unexamined packages remain explicitly counted.
