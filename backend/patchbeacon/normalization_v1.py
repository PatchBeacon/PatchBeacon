"""Versioned CSAF projection used by migration 0004 and ingestion.

Keep this module stable once released; change projections via a new migration.
Original documents remain authoritative. Unresolved product references are kept
as references, not silently mapped to other products.
"""
from datetime import datetime
from sqlalchemy import (Table, Column, BigInteger, Integer, Text, DateTime, Numeric,
                        ForeignKey, ForeignKeyConstraint, CheckConstraint, Index, select)
from sqlalchemy.dialects.postgresql import JSONB
from .database import Base

metadata = Base.metadata

def revision():
    return Column("revision_id", BigInteger, ForeignKey("advisory_revisions.id"), primary_key=True)

def vulnerability_fk():
    return ForeignKeyConstraint(["revision_id", "vulnerability_ordinal"],
                                ["revision_vulnerabilities.revision_id", "revision_vulnerabilities.ordinal"])

def vulnerability():
    return Column("vulnerability_ordinal", Integer, primary_key=True)

products = Table("revision_products", metadata, revision(),
    Column("product_id", Text, primary_key=True),
    Column("name", Text, nullable=False),
    Column("cpe", Text, index=True),
    Column("purl", Text, index=True),
    Column("branch_path", JSONB, nullable=False),
    Column("identification", JSONB, nullable=False),
    Column("relationship", JSONB),
    Column("details", JSONB, nullable=False))

identifiers = Table("revision_product_identifiers", metadata, revision(),
    Column("product_id", Text, primary_key=True),
    Column("kind", Text, primary_key=True),
    Column("value", Text, primary_key=True),
    ForeignKeyConstraint(["revision_id", "product_id"],
                         ["revision_products.revision_id", "revision_products.product_id"]))
Index("ix_revision_product_identifiers_lookup", identifiers.c.kind, identifiers.c.value)

groups = Table("revision_product_groups", metadata, revision(),
    Column("group_id", Text, primary_key=True),
    Column("product_id", Text, primary_key=True),
    Column("summary", Text))

statuses = Table("revision_product_statuses", metadata, revision(), vulnerability(),
    Column("product_id", Text, primary_key=True),
    Column("status", Text, primary_key=True),
    vulnerability_fk())
Index("ix_revision_product_statuses_status", statuses.c.status)

scores = Table("revision_cvss_scores", metadata, revision(), vulnerability(),
    Column("metric_ordinal", Integer, primary_key=True),
    Column("cvss_type", Text, primary_key=True),
    Column("version", Text),
    Column("base_score", Numeric(3, 1)),
    Column("base_severity", Text),
    Column("vector", Text),
    Column("source", Text),
    Column("details", JSONB, nullable=False),
    vulnerability_fk(),
    CheckConstraint("base_score BETWEEN 0 AND 10", name="ck_revision_cvss_score_range"))
Index("ix_revision_cvss_scores_base_score", scores.c.base_score)

score_products = Table("revision_cvss_products", metadata, revision(), vulnerability(),
    Column("metric_ordinal", Integer, primary_key=True),
    Column("cvss_type", Text, primary_key=True),
    Column("product_id", Text, primary_key=True),
    ForeignKeyConstraint(["revision_id", "vulnerability_ordinal", "metric_ordinal", "cvss_type"],
                         [f"revision_cvss_scores.{c}" for c in ("revision_id", "vulnerability_ordinal", "metric_ordinal", "cvss_type")]))

remediations = Table("revision_remediations", metadata, revision(), vulnerability(),
    Column("remediation_ordinal", Integer, primary_key=True),
    Column("category", Text, nullable=False, index=True),
    Column("description", Text, nullable=False),
    Column("url", Text),
    Column("remediation_date", DateTime(timezone=True)),
    Column("restart_category", Text),
    Column("details", JSONB, nullable=False),
    vulnerability_fk())

remediation_targets = Table("revision_remediation_targets", metadata, revision(), vulnerability(),
    Column("remediation_ordinal", Integer, primary_key=True),
    Column("target_type", Text, primary_key=True),
    Column("target_id", Text, primary_key=True),
    CheckConstraint("target_type IN ('product', 'group')", name="ck_revision_remediation_target_type"),
    ForeignKeyConstraint(["revision_id", "vulnerability_ordinal", "remediation_ordinal"],
                         [f"revision_remediations.{c}" for c in ("revision_id", "vulnerability_ordinal", "remediation_ordinal")]))

TABLES = (products, identifiers, groups, statuses, scores, score_products, remediations, remediation_targets)

def extract(revision_id, document):
    """Return insert-ready rows. No package matching or patch inference."""
    rows = {table.name: [] for table in TABLES}
    tree = document.get("product_tree", {})
    known = {}

    def product(value, path=None, relationship=None):
        pid = value["product_id"]
        helper = value.get("product_identification_helper", {})
        row = dict(revision_id=revision_id, product_id=pid, name=value["name"],
                   cpe=helper.get("cpe"), purl=helper.get("purl"),
                   branch_path=path or [], identification=helper,
                   relationship=relationship, details=value)
        if pid in known and known[pid] != row:
            raise ValueError(f"Conflicting definitions for product {pid}")
        known[pid] = row

    pending = [(branch, []) for branch in reversed(tree.get("branches", []))]
    while pending:
        branch, parent = pending.pop()
        path = parent + [{"category": branch["category"], "name": branch["name"]}]
        if "product" in branch:
            product(branch["product"], path)
        pending.extend((child, path) for child in reversed(branch.get("branches", [])))
    for value in tree.get("full_product_names", []):
        product(value)
    for field in ("relationships", "product_paths"):
        for relationship in tree.get(field, []):
            product(relationship["full_product_name"], relationship=relationship)
    rows[products.name] = list(known.values())
    for pid, row in known.items():
        helper = row["identification"]
        for kind, values in (("purl", [helper.get("purl"), *helper.get("purls", [])]),
                             ("cpe", [helper.get("cpe")])):
            for value in dict.fromkeys(v for v in values if v):
                rows[identifiers.name].append(dict(revision_id=revision_id,
                    product_id=pid, kind=kind, value=value))
    group_rows = {}
    for group in tree.get("product_groups", []):
        for pid in group["product_ids"]:
            key = (group["group_id"], pid)
            group_rows[key] = dict(revision_id=revision_id, group_id=key[0],
                                   product_id=pid, summary=group.get("summary"))
    rows[groups.name] = list(group_rows.values())

    for ordinal, vuln in enumerate(document.get("vulnerabilities", [])):
        context = dict(revision_id=revision_id, vulnerability_ordinal=ordinal)
        for status, ids in vuln.get("product_status", {}).items():
            for pid in dict.fromkeys(ids):
                rows[statuses.name].append(dict(context, product_id=pid, status=status))
        metrics = [(item, item) for item in vuln.get("scores", [])]
        metrics.extend((item, item["content"]) for item in vuln.get("metrics", []))
        for index, (item, content) in enumerate(metrics):
            for kind in ("cvss_v2", "cvss_v3", "cvss_v4"):
                if kind not in content:
                    continue
                score = content[kind]
                key = dict(context, metric_ordinal=index, cvss_type=kind)
                rows[scores.name].append(dict(key, version=score.get("version"),
                    base_score=score.get("baseScore"), base_severity=score.get("baseSeverity"),
                    vector=score.get("vectorString"), source=item.get("source"), details=score))
                for pid in dict.fromkeys(item["products"]):
                    rows[score_products.name].append(dict(key, product_id=pid))
        for index, item in enumerate(vuln.get("remediations", [])):
            key = dict(context, remediation_ordinal=index)
            date = item.get("date")
            rows[remediations.name].append(dict(key, category=item["category"],
                description=item["details"], url=item.get("url"),
                remediation_date=datetime.fromisoformat(date.replace("Z", "+00:00")) if date else None,
                restart_category=item.get("restart_required", {}).get("category"), details=item))
            for kind, field in (("product", "product_ids"), ("group", "group_ids")):
                for target in dict.fromkeys(item.get(field, [])):
                    rows[remediation_targets.name].append(dict(key, target_type=kind, target_id=target))
    return rows

def project(connection, revision_id, document):
    rows = extract(revision_id, document)
    for table in TABLES:
        values = rows[table.name]
        for offset in range(0, len(values), 1000):
            connection.execute(table.insert(), values[offset:offset+1000])
