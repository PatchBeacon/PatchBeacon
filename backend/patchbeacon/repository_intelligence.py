"""Repository Intelligence: distinguish version evidence from proof of a fix."""
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit
from sqlalchemy import text, bindparam
from sqlalchemy.dialects.postgresql import JSONB
from .linux_versions import compare_versions
from .ubuntu_channels import fix_channel, repo_channel, channel_matches, RESTRICTED, STANDARD, ESM_VERSION
from .repository_decisions import decorate, decision_rows

OFFICIAL_DOMAINS = {
    "debian": ("debian.org",), "ubuntu": ("ubuntu.com","canonical.com"),
    "kali": ("kali.org",), "rhel": ("redhat.com",),
    "rocky": ("rockylinux.org",), "almalinux": ("almalinux.org",),
    "opensuse": ("opensuse.org",), "sles": ("suse.com",),
    "fedora": ("fedoraproject.org",), "arch": ("archlinux.org","mirror.pkgbuild.com"),
    "manjaro": ("manjaro.org",),
}

def origin_hint(distribution, repo):
    """Domain hints are informational, not verified provenance."""
    domains=OFFICIAL_DOMAINS.get(distribution,())
    hosts=[]
    for ep in repo.get("endpoints",[]):
        try:
            p=urlsplit(ep.get("origin",""))
            hosts.append(p.hostname if p.scheme in ("https","http","ftp","rsync") else None)
        except (ValueError,TypeError):
            hosts.append(None)
    if hosts and all(h and any(h==d or h.endswith("."+d) for d in domains) for h in hosts):
        return "DISTRIBUTION_DOMAIN_HINT"
    return "EXTERNAL_OR_MIRROR" if any(hosts) else "UNKNOWN_OR_LOCAL"

def classify_repository(distribution,repo):
    hint=origin_hint(distribution,repo)
    visibility=repo.get("repository_visibility")
    classification=("internal" if visibility=="internal" else
        "distribution" if hint=="DISTRIBUTION_DOMAIN_HINT" else
        "external" if visibility=="external" else "unclassified")
    return dict(repo,origin_hint=hint,repository_classification=classification)

def save_report(conn, snapshot_id, report, distribution):
    conn.execute(text("""
        INSERT INTO linux_repository_scans(snapshot_id,mode,issues,installed_origins,installed_integrity)
        VALUES (:id,:mode,:issues,:origins,:integrity)
    """).bindparams(bindparam("issues",type_=JSONB),bindparam("origins",type_=JSONB),bindparam("integrity",type_=JSONB)),
        dict(id=snapshot_id,mode=report.mode,issues=report.issues,origins=report.installed_origins,integrity=report.installed_integrity))
    repos = [classify_repository(distribution,repo) for repo in report.repositories]
    q = text("""
        INSERT INTO linux_repositories(snapshot_id,ordinal,repository_id,details)
        VALUES (:id,:ordinal,:repo,:details)
    """).bindparams(bindparam("details",type_=JSONB))
    if repos:
        conn.execute(q,[dict(id=snapshot_id,ordinal=i,repo=r["id"],details=r) for i,r in enumerate(repos)])
    q = text("""
        INSERT INTO linux_repository_candidates(snapshot_id,ordinal,package,architecture,version,repository_id,details)
        VALUES (:id,:ordinal,:name,:architecture,:version,:repo,:details)
    """).bindparams(bindparam("details",type_=JSONB))
    for offset in range(0,len(report.candidates),1000):
        conn.execute(q,[dict(id=snapshot_id,ordinal=i,name=c["name"],architecture=c["architecture"],
            version=c["version"],repo=c["repository_id"],details=c)
            for i,c in enumerate(report.candidates[offset:offset+1000],offset)])

def load_report(conn, snapshot_id):
    scan = conn.execute(text("""
        SELECT r.observed_at,r.mode,r.issues,r.installed_origins,r.installed_integrity,
            i.host_key,i.distribution,i.release,i.details,
            EXISTS(SELECT 1 FROM managed_hosts h WHERE h.host_key=i.host_key)
            AND i.id=(SELECT max(s.id) FROM linux_inventory_snapshots s WHERE s.host_key=i.host_key) AS editable
        FROM linux_repository_scans r JOIN linux_inventory_snapshots i ON i.id=r.snapshot_id
        WHERE r.snapshot_id=:id
    """),{"id":snapshot_id}).mappings().one_or_none()
    if scan is None:
        return None
    repositories = conn.execute(text("""
        SELECT ordinal,details FROM linux_repositories WHERE snapshot_id=:id ORDER BY ordinal
    """),{"id":snapshot_id}).mappings().all()
    inventory=dict(distribution=scan["distribution"],release=scan["release"],variant=scan["details"].get("variant",""))
    decisions=decision_rows(conn,scan["host_key"])
    repositories=[decorate(classify_repository(scan["distribution"],dict(r["details"],ordinal=r["ordinal"])),
                           inventory,decisions,editable=scan["editable"]) for r in repositories]
    candidates = conn.execute(text("""
        SELECT details FROM linux_repository_candidates WHERE snapshot_id=:id ORDER BY ordinal
    """),{"id":snapshot_id}).scalars().all()
    return dict(observed_at=scan["observed_at"].isoformat(), mode=scan["mode"],
                issues=scan["issues"],repositories=repositories,candidates=candidates,
                installed_origins=scan["installed_origins"],installed_integrity=scan["installed_integrity"])

class RepositoryIntelligence:
    def __init__(self, distro, report, now=None):
        self.distro = distro
        self.report = report
        self.repos = {}
        self.by_package = {}
        self.by_installed = {}
        self.old = True
        if report is not None:
            now = now or datetime.now(timezone.utc)
            age = now - datetime.fromisoformat(report["observed_at"])
            self.old = age > timedelta(hours=24) or age < timedelta(minutes=-5)
            for repo in report["repositories"]:
                self.repos.setdefault(repo["id"], []).append(repo)
            for row in report["candidates"]:
                self.by_package.setdefault(row["name"], []).append(row)
            for row in report.get("installed_origins", []):
                self.by_installed.setdefault((row["name"],row["architecture"]),[]).append(row)

    def candidates(self, package):
        """Keep same-architecture candidates only; pacman has no arch field."""
        for row in self.by_package.get(package.name, []):
            arch = row["architecture"]
            if self.distro.family != "pacman" and (not arch or arch != package.architecture):
                continue
            configs = self.repos.get(row["repository_id"], [])
            enabled = bool(configs) and all(c.get("enabled") is True for c in configs)
            decisions={c.get("manual_trust","trusted") for c in configs}
            if "untrusted" in decisions:
                continue
            manual="trusted" if enabled and decisions=={"trusted"} else "automatic"
            trust_source=("administrator" if any(c.get("manual_trust_source")=="administrator" for c in configs)
                          else "default") if manual=="trusted" else "unresolved"
            yield dict(row, configured_enabled=enabled,manual_trust=manual,manual_trust_source=trust_source,
                       origin_hints=sorted({c.get("origin_hint","UNKNOWN_OR_LOCAL") for c in configs}))

    def installed_origins(self, package):
        matches = []
        for row in self.by_installed.get((package.name,package.architecture),[]):
            try:
                if compare_versions(self.distro.family,row["version"],package.version) == 0:
                    matches.append(row)
            except (ValueError,TypeError,RuntimeError):
                continue
        return matches

    def fix_channel_configured(self, rule):
        channel=fix_channel(rule)
        if channel not in RESTRICTED or self.report is None or self.old:
            return None
        if any(c.get("enabled") is True and c.get("manual_trust","trusted")!="untrusted"
               and channel_matches(channel,repo_channel(c,self.distro.release))
               for configs in self.repos.values() for c in configs):
            return True
        # Absence from the scan is not evidence that the subscription is absent.
        return None

    def inspect(self, package, rule):
        """A cache hit is not a live availability check or a provenance proof."""
        result = dict(status="UNKNOWN", reason="repository_scan_missing", matching_candidates=[])
        if self.report is None:
            return result
        if self.old:
            return dict(result, reason="repository_observation_old")
        if rule.distribution != self.distro.id or not rule.fixed_version or rule.state not in ("fixed","affected"):
            return dict(result, reason="vendor_fix_boundary_unavailable")
        if rule.architecture and rule.architecture != package.architecture:
            return dict(result, reason="architecture_mismatch")
        if rule.variant and rule.variant != self.distro.variant:
            return dict(result, reason="distribution_variant_mismatch")
        expected_release = self.distro.release.split(".")[0] if rule.release_scope == "major" else self.distro.release
        if rule.release_scope not in ("major","exact") or expected_release != rule.release:
            return dict(result, reason="release_mismatch")
        channel=fix_channel(rule)
        found = []
        comparable = 0
        for row in self.candidates(package):
            configs=self.repos.get(row["repository_id"],[])
            observed={repo_channel(c,self.distro.release) for c in configs}
            if channel in RESTRICTED and (not row["configured_enabled"] or not observed or
                    not all(channel_matches(channel,c) for c in observed)):
                continue
            if channel==STANDARD and any(c is not None for c in observed):
                continue
            if rule.package_kind == "source":
                if self.distro.family != "deb" or row["source_name"] != rule.package or package.source_name != rule.package:
                    continue
                version = row["source_version"]
                installed = package.source_version
            elif rule.package_kind == "binary" and package.name == rule.package:
                version, installed = row["version"], package.version
            else:
                continue
            if not version or not installed:
                continue
            if channel==STANDARD and ESM_VERSION.fullmatch(version):
                continue
            try:
                compare = lambda a,b: compare_versions(self.distro.family,a,b)
                meets = compare(version, rule.fixed_version) >= 0 and compare(version,installed) > 0
                comparable += 1
                if meets:
                    found.append(dict(row, compared_version=version,
                                      scope_key=rule.scope_key, fix_channel=channel, vendor_rule_scope_verified=rule.scope_verified))
            except (ValueError,TypeError,RuntimeError):
                continue
        if found:
            verified = [r for r in found if r.get("observation")=="live" and r.get("artifact_status")=="VERIFIED"
                        and r.get("configured_enabled")]
            live = [r for r in found if r.get("observation")=="live"]
            manual=[r for r in found if r["manual_trust"]=="trusted" and r["manual_trust_source"]=="administrator"]
            accepted=[r for r in found if r["manual_trust"]=="trusted"]
            status = ("VERIFIED_PACKAGE_AVAILABLE" if verified else "FIX_VERSION_IN_LIVE_INDEX" if live else
                      "FIX_VERSION_IN_MANUALLY_TRUSTED_CACHE" if manual else
                      "FIX_VERSION_IN_TRUSTED_CACHE" if accepted else "FIX_VERSION_IN_CACHE")
            return dict(status=status,reason="version_matches_only",
                        matching_candidates=found)
        if channel in RESTRICTED:
            return dict(result,reason="ubuntu_pro_matching_candidate_not_observed")
        if comparable and not self.report["issues"]:
            return dict(result,status="NO_MATCH_IN_CACHE",reason="no_observed_candidate_meets_fix")
        return dict(result,reason="candidate_or_source_data_incomplete")

    def updates(self, package):
        if self.old:
            return []
        rows = []
        for row in self.candidates(package):
            try:
                if compare_versions(self.distro.family,row["version"],package.version) > 0:
                    rows.append(row)
            except (ValueError,TypeError,RuntimeError):
                continue
        return rows
