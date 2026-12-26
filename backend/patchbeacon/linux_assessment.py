"""Evaluate inventory snapshots with explicit per-package provenance evidence."""
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from functools import partial
from sqlalchemy import text
from .linux_inventory import Distribution, Package
from .release_policy import require_supported, supported_release
from .repository_intelligence import RepositoryIntelligence, load_report
from .linux_versions import compare_versions
from .ubuntu_vex import lookup_key, source_product, REFERENCE_STATES
from .ubuntu_channels import fix_channel, RESTRICTED
from .package_matching import evaluate, version_match_detail, Rule, Finding, Status, FixAvailability

def assess_snapshot(engine, snapshot_id, evidence=None, *, upstream_release=None):
    """Return findings, not a clean bill of health for unmatched packages.

    Evidence is operator-verified input keyed by package ordinal. Automatic
    cache observations are separate from definitive provenance and live availability.
    Candidate versions must use the rule's package kind (source or binary).
    """
    evidence = evidence or {}
    now = datetime.now(timezone.utc)
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        row = conn.execute(text("""
            SELECT details FROM linux_inventory_snapshots WHERE id=:id
        """), {"id": snapshot_id}).scalar_one()
        distro = Distribution(**row)
        require_supported(distro)
        if upstream_release and not supported_release("debian", upstream_release):
            raise ValueError("Unsupported Debian reference release")
        repository_report = load_report(conn, snapshot_id)
        intelligence = RepositoryIntelligence(distro, repository_report, now)
        parent, parent_release = ("arch", "rolling") if distro.id == "manjaro" else (
            ("debian", upstream_release) if distro.id == "kali" and upstream_release else ("", ""))
        total = conn.execute(text("""
            SELECT count(*) FROM linux_inventory_packages WHERE snapshot_id=:id
        """), {"id": snapshot_id}).scalar_one()
        vex={}
        vex_checked_at=None
        if distro.id=="ubuntu":
            vex_checked_at=conn.execute(text("SELECT checked_at FROM linux_feed_state WHERE source=\'vex-ubuntu\'")).scalar_one_or_none()
            # Exact installed versions take precedence. Also fetch VEX rows
            # explicitly referenced by an open OSV source PURL for the same
            # CVE, so open vendor states may be shown as publisher workflow
            # (not proof of applicability to the installed version).
            for v in conn.execute(text("""
                SELECT p.ordinal,r.rule,r.details,s.checked_at,r.snapshot_id,r.id
                FROM linux_inventory_packages p
                JOIN linux_package_rules r ON r.distribution='ubuntu'
                    AND r.release=:release AND r.package_kind='source'
                    AND r.package=p.source_name AND r.source='vex-ubuntu'
                    AND (r.rule->>'observed_affected_version'=p.source_version
                      OR EXISTS (SELECT 1 FROM linux_package_rules o
                        JOIN linux_feed_state os ON os.source=o.source AND os.snapshot_id=o.snapshot_id
                        WHERE o.distribution=r.distribution AND o.release=r.release
                          AND o.package=r.package AND o.package_kind='source' AND o.cve=r.cve
                          AND o.source='osv-ubuntu' AND o.rule->>'fixed_version' IS NULL
                          AND o.details#>>'{affected,package,purl}'=r.details->>'product'
                          AND os.checked_at BETWEEN :old AND :future))
                JOIN linux_feed_state s ON s.source=r.source AND s.snapshot_id=r.snapshot_id
                WHERE p.snapshot_id=:id AND s.checked_at BETWEEN :old AND :future
            """),dict(release=distro.release,id=snapshot_id,old=now-timedelta(hours=24),
                      future=now+timedelta(minutes=5))).mappings():
                vr=Rule(**v["rule"])
                key=lookup_key(v["ordinal"],vr)
                if key:
                    vex.setdefault((key,vr.observed_affected_version),[]).append(dict(state=vr.state,source="vex-ubuntu",
                        snapshot_id=v["snapshot_id"],rule_id=v["id"],
                        checked_at=v["checked_at"].isoformat(),details=v["details"]))
        matches = conn.execute(text("""
            SELECT p.ordinal, p.name, p.version, p.architecture, p.source_name,
                   p.source_version, p.vendor, r.rule, r.details AS rule_details, s.checked_at, s.source,
                   r.snapshot_id AS feed_snapshot_id, r.id AS rule_id
            FROM linux_inventory_packages p
            JOIN linux_package_rules r ON ((r.distribution=:distribution AND (r.release=:release OR
                (r.rule->>'release_scope'='major' AND r.release=split_part(:release, '.', 1))))
                OR (r.distribution=:parent AND r.release=:parent_release))
              AND ((r.package_kind='binary' AND r.package=p.name)
                OR (r.package_kind='source' AND r.package=p.source_name))
            JOIN linux_feed_state s ON s.source=r.source AND s.snapshot_id=r.snapshot_id
            WHERE p.snapshot_id=:id AND r.source<>'vex-ubuntu'
            ORDER BY p.ordinal, r.cve, r.id
        """), dict(distribution=distro.id, release=distro.release, id=snapshot_id, parent=parent, parent_release=parent_release)).mappings()
        findings = []
        matched = set()
        parent_matched = set()
        for row in matches:
            ordinal = row["ordinal"]
            package = Package(**{key: row[key] for key in
                ("name", "version", "architecture", "source_name", "source_version", "vendor")})
            rule = Rule(**row["rule"])
            proof = evidence.get(str(ordinal), {})
            if rule.distribution != distro.id:
                parent_matched.add(ordinal)
                finding = Finding(Status.UNKNOWN, FixAvailability.UNKNOWN, "upstream_candidate_only")
            elif now - row["checked_at"] > timedelta(hours=24):
                matched.add(ordinal)
                finding = Finding(Status.UNKNOWN, FixAvailability.UNKNOWN, "vendor_feed_not_recently_checked")
            else:
                matched.add(ordinal)
                scopes = proof.get("verified_scopes", [])
                if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
                    raise ValueError("Invalid verified scopes")
                finding = evaluate(distro, package, rule, partial(compare_versions, distro.family),
                    origin_verified=proof.get("origin_verified") is True,
                    candidate_version=proof.get(rule.package_kind + "_candidate_version"),
                    candidate_scope_verified=proof.get(rule.package_kind + "_candidate_scope_verified") is True,
                    repository_checked=proof.get("repository_checked") is True,
                    verified_scopes=tuple(scopes))
            fresh=now-timedelta(hours=24)<=row["checked_at"]<=now+timedelta(minutes=5)
            vendor_key=lookup_key(ordinal,rule)
            vendor_observations=vex.get((vendor_key,package.source_version),[]) if fresh and not rule.fixed_version else []
            vendor_status_scope="installed_version" if vendor_observations else None
            if (not vendor_observations and fresh and not rule.fixed_version
                    and rule.state=="unknown" and row["source"]=="osv-ubuntu" and vendor_key):
                # An open statement about the OSV reference source version is
                # publisher workflow, not proof that an older host is affected.
                product=source_product(row["rule_details"].get("affected",{}).get("package",{}).get("purl"))
                if product:
                    release,channel,name,reference_version=product
                    if (release,channel,name)==(rule.release,vendor_key[-1],rule.package):
                        reference=vex.get((vendor_key,reference_version),[])
                        if reference and {v["state"] for v in reference} <= REFERENCE_STATES:
                            vendor_observations=reference
                            vendor_status_scope="vendor_reference_version"
            vendor_states={item["state"] for item in vendor_observations}
            vendor_state=next(iter(vendor_states)) if len(vendor_states)==1 else None
            comparison,comparison_reason="VERSION_UNDETERMINED","vendor_feed_not_recently_checked"
            if rule.distribution!=distro.id:
                comparison_reason="upstream_candidate_only"
            elif fresh:
                comparison,comparison_reason=version_match_detail(distro,package,rule,partial(compare_versions,distro.family),vendor_state=vendor_state)
                if vendor_status_scope=="vendor_reference_version" and vendor_state in REFERENCE_STATES:
                    comparison_reason="vendor_status_reference_version"
                if comparison=="VENDOR_STATUS_UNCLEAR" and row["source"]=="osv-ubuntu" and not vendor_observations:
                    if vex_checked_at is None:
                        comparison_reason="vendor_vex_feed_missing"
                    elif not now-timedelta(hours=24)<=vex_checked_at<=now+timedelta(minutes=5):
                        comparison_reason="vendor_vex_feed_stale"
                    else:
                        comparison_reason="vendor_vex_no_matching_statement"
                if comparison=="VENDOR_STATUS_UNCLEAR" and len(vendor_states)>1:
                    comparison_reason="vendor_status_conflict"
            channel=fix_channel(rule)
            repository = intelligence.inspect(package, rule)
            configured=intelligence.fix_channel_configured(rule)
            if not fresh:
                repository = dict(status="UNKNOWN", reason="vendor_feed_not_recently_checked", matching_candidates=[])
            if comparison=="FIX_REQUIRES_UBUNTU_PRO" and repository["matching_candidates"]:
                comparison,comparison_reason="FIX_NEEDED_UBUNTU_PRO","ubuntu_pro_matching_candidate_observed"
            findings.append(dict(package_ordinal=ordinal, package=package.name,
                installed_version=package.version, installed_source_version=package.source_version,
                architecture=package.architecture, cve=rule.cve, vendor_source=row["source"],
                feed_snapshot_id=row["feed_snapshot_id"], feed_checked_at=row["checked_at"].isoformat(),
                rule_id=row["rule_id"], rule=asdict(rule),
                fixed_version=rule.fixed_version, fix_channel=channel, fix_channel_configured=configured,
                vendor_status_evidence=vendor_observations, vendor_status_scope=vendor_status_scope, version_match=comparison, version_match_reason=comparison_reason, scope_key=rule.scope_key, rule_distribution=rule.distribution, repository_intelligence=repository, installed_origin_hints=intelligence.installed_origins(package), **asdict(finding)))
        feed_versions = [dict(source=r["source"],snapshot_id=r["snapshot_id"],checked_at=r["checked_at"].isoformat(),
                              sha256=r["sha256"],recently_checked=now-timedelta(hours=24)<=r["checked_at"]<=now+timedelta(minutes=5))
                         for r in conn.execute(text("""
                            SELECT s.source,s.snapshot_id,s.checked_at,f.sha256
                            FROM linux_feed_state s JOIN linux_feed_snapshots f ON f.id=s.snapshot_id
                            ORDER BY s.source
                         """)).mappings()]
        scope_rule_sources = conn.execute(text("""
            SELECT DISTINCT r.source FROM linux_package_rules r
            JOIN linux_feed_state s ON s.source=r.source AND s.snapshot_id=r.snapshot_id
            WHERE r.distribution=:distribution
              AND (r.release=:release OR (r.rule->>'release_scope'='major'
                    AND r.release=split_part(:release,'.',1)))
              AND (r.rule->>'variant' IS NULL OR r.rule->>'variant'=:variant)
            ORDER BY r.source
        """),dict(distribution=distro.id,release=distro.release,variant=distro.variant)).scalars().all()
        cve_refs = {}
        cves = sorted({item["cve"] for item in findings})
        if cves:
            for ref in conn.execute(text("""
                SELECT DISTINCT v.cve_id, a.tracking_id, p.name AS provider, l.revision_id,
                    EXISTS (SELECT 1 FROM revision_remediations m WHERE m.revision_id=v.revision_id
                         AND m.vulnerability_ordinal=v.ordinal AND m.category='vendor_fix') AS vendor_fix_reported
                FROM revision_vulnerabilities v
                JOIN latest_advisory_revisions l ON l.revision_id=v.revision_id
                JOIN advisories a ON a.id=l.advisory_id
                JOIN providers p ON p.id=a.provider_id
                WHERE v.cve_id = ANY(CAST(:cves AS text[]))
            """), {"cves": cves}).mappings():
                cve_refs.setdefault(ref["cve_id"], []).append(
                    {key: ref[key] for key in ("tracking_id", "provider", "revision_id", "vendor_fix_reported")})
        update_candidates = []
        for row in conn.execute(text("""
            SELECT ordinal,name,version,architecture,source_name,source_version,vendor
            FROM linux_inventory_packages WHERE snapshot_id=:id ORDER BY ordinal
        """), {"id":snapshot_id}).mappings():
            package = Package(**{key:row[key] for key in ("name","version","architecture","source_name","source_version","vendor")})
            candidates = intelligence.updates(package)
            if candidates:
                update_candidates.append(dict(package_ordinal=row["ordinal"],package=package.name,
                    installed_version=package.version,candidates=candidates))
    missing=[f for f in findings if f["version_match"] in ("FIX_NEEDED","FIX_REQUIRES_UBUNTU_PRO","FIX_NEEDED_UBUNTU_PRO")]
    pro_missing=[f for f in missing if f["fix_channel"] in RESTRICTED]
    return dict(snapshot_id=snapshot_id, assessed_at=now.isoformat(), feed_versions=feed_versions,
                fix_needed_rule_observations=len(missing),
                pro_fix_needed_cves=len({f["cve"] for f in pro_missing}),
                pro_fix_needed_packages=len({(f["package"],f["architecture"]) for f in pro_missing}),
                fix_needed_cves=len({f["cve"] for f in missing}),
                fix_needed_packages=len({(f["package"],f["architecture"]) for f in missing}),
                updatable_packages=len(update_candidates),
                scope_rule_sources=scope_rule_sources,
                distribution=distro.id, release=distro.release, family=distro.family, variant=distro.variant,
                installed_packages=total, packages_with_rules=len(matched),
                packages_without_rules=total-len(matched), upstream_candidate_packages=len(parent_matched), findings=findings, csaf_references=cve_refs,
                repository_observation=None if repository_report is None else {k:v for k,v in repository_report.items() if k not in ("candidates","installed_origins")},
                repository_update_candidates=update_candidates,
                coverage_warning="Missing rules do not mean not affected. Repository observations distinguish cache, live index and verified downloads; a matching version or signed package alone does not establish CVE applicability or installed provenance.")
