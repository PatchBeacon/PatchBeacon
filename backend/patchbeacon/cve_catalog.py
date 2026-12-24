"""Read the locally imported CVE catalogue independently of host findings."""
from sqlalchemy import text

# CSAF vulnerability release/disclosure dates describe the vulnerability.
# A vendor advisory publication is only a fallback, not an official CVE date.
# Keep both independently, aggregate across revisions and current Linux rules.
CATALOG = text("""
WITH csaf AS (
    SELECT v.cve_id AS cve,
        min(coalesce(patchbeacon_feed_date(v.details->>'disclosure_date'),
                     patchbeacon_feed_date(v.details->>'release_date'))) AS release_date,
        min((r.release_date AT TIME ZONE 'UTC')::date) AS advisory_date,
        max(nullif(left(v.details->>'title',512),'')) AS title,
        'CSAF: '||p.name AS source,
        count(DISTINCT r.advisory_id)::bigint AS advisory_count,
        0::bigint AS rule_count
    FROM revision_vulnerabilities v
    JOIN advisory_revisions r ON r.id=v.revision_id
    JOIN advisories a ON a.id=r.advisory_id
    JOIN providers p ON p.id=a.provider_id
    WHERE v.cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
      AND (CAST(:cve AS text) IS NULL OR v.cve_id=:cve)
    GROUP BY v.cve_id,p.name
), linux AS (
    SELECT r.cve, NULL::date AS release_date,
        min(coalesce(patchbeacon_feed_date(r.details->>'published'),
                     patchbeacon_feed_date(r.details->'issued'->>'date'))) AS advisory_date,
        max(nullif(left(coalesce(r.details->>'summary',r.details->>'description'),512),'')) AS title,
        'Linux: '||r.source AS source,0::bigint AS advisory_count,
        count(*)::bigint AS rule_count
    FROM linux_package_rules r
    JOIN linux_feed_state s ON s.source=r.source AND s.snapshot_id=r.snapshot_id
    WHERE r.cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
      AND (CAST(:cve AS text) IS NULL OR r.cve=:cve)
    GROUP BY r.cve,r.source
), observations AS (
    SELECT * FROM csaf UNION ALL SELECT * FROM linux
), catalog AS (
    SELECT cve,min(release_date) AS release_date,min(advisory_date) AS advisory_date,
        coalesce(min(release_date),min(advisory_date)) AS effective_date,
        CASE WHEN min(release_date) IS NOT NULL THEN 'release'
             WHEN min(advisory_date) IS NOT NULL THEN 'advisory'
             ELSE 'unknown' END AS date_kind,
        max(title) AS title,array_agg(DISTINCT source ORDER BY source) AS sources,
        sum(advisory_count)::bigint AS advisory_count,sum(rule_count)::bigint AS rule_count
    FROM observations GROUP BY cve
)
SELECT *, count(*) OVER() AS total FROM catalog
WHERE CAST(:since AS date) IS NULL OR effective_date>=:since
    OR (effective_date IS NULL AND :include_undated)
ORDER BY effective_date DESC NULLS LAST,cve DESC
LIMIT :limit OFFSET :offset
""")

def list_cves(engine,*,since=None,cve=None,include_undated=False,limit=50,offset=0):
    with engine.begin() as conn:
        # Keep a heavy catalogue request bounded independently of scan workers.
        conn.execute(text("SET LOCAL statement_timeout = '25s'"))
        rows=[dict(row) for row in conn.execute(CATALOG,
            dict(since=since,cve=cve,include_undated=include_undated,limit=limit+1,offset=offset)).mappings()]
    total=rows[0]["total"] if rows else (0 if offset==0 else None)
    for row in rows:
        row.pop("total")
    return dict(items=rows[:limit],total=total,limit=limit,offset=offset,
                has_more=len(rows)>limit,since=since,include_undated=include_undated)
