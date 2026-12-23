"""Evaluate inventory snapshots with explicit per-package provenance evidence."""
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from functools import partial
from sqlalchemy import text
from .linux_inventory import Distribution, Package
from .linux_versions import compare_versions
from .package_matching import evaluate, Rule, Finding, Status, FixAvailability

def assess_snapshot(engine, snapshot_id, evidence=None):
    """Return findings, not a clean bill of health for unmatched packages.

    Evidence is operator-verified input keyed by package ordinal. Automatic
    repository provenance and candidate collection are deliberately separate.
    Candidate versions must use the rule's package kind (source or binary).
    """
    evidence = evidence or {}
    now = datetime.now(timezone.utc)
    with engine.connect() as conn:
        row = conn.execute(text("""
            SELECT details FROM linux_inventory_snapshots WHERE id=:id
        """), {"id": snapshot_id}).scalar_one()
        distro = Distribution(**row)
        total = conn.execute(text("""
            SELECT count(*) FROM linux_inventory_packages WHERE snapshot_id=:id
        """), {"id": snapshot_id}).scalar_one()
        matches = conn.execute(text("""
            SELECT p.ordinal, p.name, p.version, p.architecture, p.source_name,
                   p.source_version, p.vendor, r.rule, s.checked_at, s.source
            FROM linux_inventory_packages p
            JOIN linux_package_rules r ON r.distribution=:distribution AND (r.release=:release OR
                (r.rule->>'release_scope'='major' AND r.release=split_part(:release, '.', 1)))
              AND ((r.package_kind='binary' AND r.package=p.name)
                OR (r.package_kind='source' AND r.package=p.source_name))
            JOIN linux_feed_state s ON s.source=r.source AND s.snapshot_id=r.snapshot_id
            WHERE p.snapshot_id=:id
            ORDER BY p.ordinal, r.cve, r.id
        """), dict(distribution=distro.id, release=distro.release, id=snapshot_id)).mappings()
        findings = []
        matched = set()
        for row in matches:
            ordinal = row["ordinal"]
            matched.add(ordinal)
            package = Package(**{key: row[key] for key in
                ("name", "version", "architecture", "source_name", "source_version", "vendor")})
            rule = Rule(**row["rule"])
            proof = evidence.get(str(ordinal), {})
            if now - row["checked_at"] > timedelta(hours=24):
                finding = Finding(Status.UNKNOWN, FixAvailability.UNKNOWN, "vendor_feed_not_recently_checked")
            else:
                finding = evaluate(distro, package, rule, partial(compare_versions, distro.family),
                    origin_verified=proof.get("origin_verified") is True,
                    candidate_version=proof.get(rule.package_kind + "_candidate_version"),
                    candidate_scope_verified=proof.get(rule.package_kind + "_candidate_scope_verified") is True,
                    repository_checked=proof.get("repository_checked") is True,
                    verified_scopes=tuple(proof.get("verified_scopes", [])))
            findings.append(dict(package_ordinal=ordinal, package=package.name,
                installed_version=package.version, cve=rule.cve, vendor_source=row["source"],
                fixed_version=rule.fixed_version, scope_key=rule.scope_key, **asdict(finding)))
    return dict(snapshot_id=snapshot_id, distribution=distro.id, release=distro.release,
                installed_packages=total, packages_with_rules=len(matched),
                packages_without_rules=total-len(matched), findings=findings,
                coverage_warning="Missing rules do not mean not affected.")
