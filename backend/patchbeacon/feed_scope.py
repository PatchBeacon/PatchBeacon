"""Demand-driven vendor feeds: latest detected release of registered hosts."""
import logging
from sqlalchemy import text, bindparam
from sqlalchemy.dialects.postgresql import JSONB
from .release_policy import supported_release

LOG=logging.getLogger(__name__)
# Shared with refresh_source; cleanup and refresh must never overlap.
LOCK_ID=0x50415443484C4E58

def host_releases(conn):
    """Retain disabled but registered hosts; never infer a release from names."""
    return [dict(row) for row in conn.execute(text("""
        SELECT h.host_key,i.distribution,i.release,i.architecture
        FROM managed_hosts h
        LEFT JOIN LATERAL (
            SELECT distribution,release,architecture
            FROM linux_inventory_snapshots
            WHERE host_key=h.host_key ORDER BY id DESC LIMIT 1
        ) i ON true
        ORDER BY h.host_key
    """)).mappings()]

def required_scopes(hosts):
    return {(h["distribution"],h["release"]) for h in hosts
            if h["distribution"] and h["release"]
            and supported_release(h["distribution"],h["release"])}

def source_scopes(name,scopes):
    if name=="vex-ubuntu":
        return {(d,r) for d,r in scopes if d=="ubuntu"}
    if name.startswith("osv-"):
        distro=name[4:]
        return {(d,r) for d,r in scopes if d==distro}
    if name in ("debian","arch"):
        return {(d,r) for d,r in scopes if d==name}
    if name.startswith("fedora-"):
        release=name.split("-",2)[1]
        return {("fedora",release)} & scopes
    return set()

def rule_needed(rule,scopes):
    if (rule.distribution,rule.release) in scopes:
        return True
    return rule.release_scope=="major" and any(
        distro==rule.distribution and release.split(".",1)[0]==rule.release
        for distro,release in scopes)

# Exactly the same release matching as rule_needed; no CVE identifier heuristics.
UNNEEDED="""
    NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements(CAST(:scopes AS jsonb)) AS wanted(scope)
        WHERE r.distribution=wanted.scope->>0
          AND (r.release=wanted.scope->>1 OR
            (r.rule->>'release_scope'='major' AND
             r.release=split_part(wanted.scope->>1,'.',1)))
    )
"""

def prune_rules(engine,*,apply=False):
    """Preview or delete only current rules, never historical observations."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"),{"id":LOCK_ID})
        hosts=host_releases(conn)
        scopes=required_scopes(hosts)
        params={"scopes":[list(s) for s in sorted(scopes)]}
        def statement(sql):
            return text(sql).bindparams(bindparam("scopes",type_=JSONB))
        rows=[dict(row) for row in conn.execute(statement("""
            SELECT r.source,r.distribution,r.release,count(*) AS rules
            FROM linux_package_rules r WHERE
        """+UNNEEDED+" GROUP BY r.source,r.distribution,r.release ORDER BY r.source,r.distribution,r.release"),params).mappings()]
        deleted=0
        if apply and rows:
            deleted=conn.execute(statement("DELETE FROM linux_package_rules r WHERE "+UNNEEDED),params).rowcount
            # A future host may need the removed rules even if the vendor
            # returns the same archive. Invalidate only affected projections.
            conn.execute(text("""
                UPDATE linux_feed_state SET scope_filter=NULL
                WHERE source=ANY(:sources)
            """),{"sources":sorted({r["source"] for r in rows})})
            LOG.info("Removed %d unneeded Linux package rules",deleted)
        return dict(hosts=hosts,required_scopes=[list(s) for s in sorted(scopes)],
                    removable=rows,removable_count=sum(r["rules"] for r in rows),
                    deleted=deleted,applied=apply)
