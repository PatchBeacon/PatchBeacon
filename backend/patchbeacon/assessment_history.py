"""Append-only observations; missing findings never imply remediation."""
from collections import Counter
from datetime import datetime
import re
from sqlalchemy import text, bindparam
from sqlalchemy.dialects.postgresql import JSONB
from .linux_assessment import assess_snapshot
from .scan_diagnostics import saved_reasons
from .package_matching import VERSION_MATCHES

STATUSES = ("VULNERABLE","PATCHED","NOT_AFFECTED","UNKNOWN")

FINDING_VIEWS=("open","actionable","unresolved","resolved","all")

def finding_view_predicate(alias=""):
    """Static SQL; a conflicting positive finding always remains visible."""
    if alias not in ("","f."):
        raise ValueError("Invalid finding alias")
    status=alias+"status"
    version="COALESCE("+alias+"details->>'version_match','')"
    actionable=f"({status}='VULNERABLE' OR {version} IN ('FIX_NEEDED','FIX_REQUIRES_UBUNTU_PRO','FIX_NEEDED_UBUNTU_PRO','NO_FIX_AVAILABLE','FIX_DEFERRED','WILL_NOT_FIX','FIX_IN_PROGRESS'))"
    resolved=f"(NOT {actionable} AND ({status} IN ('PATCHED','NOT_AFFECTED') OR {version}='FIX_MET'))"
    return (f"(:finding_view='all' OR (:finding_view='open' AND NOT {resolved}) "
            f"OR (:finding_view='actionable' AND {actionable}) "
            f"OR (:finding_view='resolved' AND {resolved}) "
            f"OR (:finding_view='unresolved' AND NOT {resolved} AND NOT {actionable}))")

def persist_assessment(conn, report, *, scan_run_id=None, settings=None):
    from .storage_policy import guard_storage
    guard_storage(settings,conn)
    snapshot_id=report["snapshot_id"]
    host_key=conn.execute(text("SELECT host_key FROM linux_inventory_snapshots WHERE id=:id"),
                          {"id":snapshot_id}).scalar_one()
    if scan_run_id is not None:
        run=conn.execute(text("""
            SELECT host_key,snapshot_id,status FROM host_scan_runs WHERE id=:id FOR UPDATE
        """),{"id":scan_run_id}).mappings().one()
        if run["host_key"]!=host_key or run["snapshot_id"]!=snapshot_id or run["status"]!="RUNNING":
            raise ValueError("Assessment does not match active scan")
    findings=report["findings"]
    counts=Counter(str(f["status"]) for f in findings)
    if set(counts)-set(STATUSES):
        raise ValueError("Unknown assessment status")
    counts={status:counts[status] for status in STATUSES}
    summary={k:v for k,v in report.items() if k!="findings"}
    # Immutable copy of the exact assessment, including feed identifiers,
    # rule content, repository observations and CSAF revision references.
    aid=conn.execute(text("""
        INSERT INTO host_assessments(host_key,snapshot_id,scan_run_id,assessed_at,summary,status_counts,finding_count)
        VALUES (:host,:snapshot,:run,:at,:summary,:counts,:count) RETURNING id
    """).bindparams(bindparam("summary",type_=JSONB),bindparam("counts",type_=JSONB)),
        dict(host=host_key,snapshot=snapshot_id,run=scan_run_id,at=datetime.fromisoformat(report["assessed_at"]),
             summary=summary,counts=counts,count=len(findings))).scalar_one()
    query=text("""
        INSERT INTO host_assessment_findings(assessment_id,ordinal,package_ordinal,package,architecture,cve,status,vendor_source,details)
        VALUES (:id,:ordinal,:pkg_ordinal,:package,:arch,:cve,:status,:source,:details)
    """).bindparams(bindparam("details",type_=JSONB))
    for offset in range(0,len(findings),500):
        guard_storage(settings,conn)
        conn.execute(query,[dict(id=aid,ordinal=i,pkg_ordinal=f["package_ordinal"],package=f["package"],
            arch=f["architecture"],cve=f["cve"],status=str(f["status"]),source=f["vendor_source"],details=f)
            for i,f in enumerate(findings[offset:offset+500],offset)])
    return aid

def assess_and_store(engine,snapshot_id,evidence=None,*,upstream_release=None,notify=False):
    if not notify:
        report=assess_snapshot(engine,snapshot_id,evidence,upstream_release=upstream_release)
        with engine.begin() as conn:
            aid=persist_assessment(conn,report)
        return dict(report,assessment_id=aid)
    # Explicit opt-in only for the current inventory of a registered host.
    # Historical reevaluations must not create misleading live alerts.
    from .managed_hosts import scheduler_lock, host_lock_id
    from .notification_events import record_events
    with engine.connect() as conn:
        host=conn.execute(text("SELECT host_key FROM linux_inventory_snapshots WHERE id=:id"),
                          {"id":snapshot_id}).scalar_one()
    with scheduler_lock(engine,host_lock_id(host)) as conn:
        def require_current():
            current=conn.execute(text("""
                SELECT (SELECT id FROM linux_inventory_snapshots WHERE host_key=:host
                        ORDER BY collected_at DESC,id DESC LIMIT 1)
                FROM managed_hosts WHERE host_key=:host
            """),{"host":host}).scalar_one_or_none()
            if current!=snapshot_id:
                raise ValueError("Notifications require the latest inventory of a registered host")
        with conn.begin():
            require_current()
        report=assess_snapshot(engine,snapshot_id,evidence,upstream_release=upstream_release)
        with conn.begin():
            require_current()
            aid=persist_assessment(conn,report)
            count=record_events(conn,aid,host,report)
    return dict(report,assessment_id=aid,notification_events=count)

def page(limit,offset):
    if type(limit) is not int or type(offset) is not int or not 1<=limit<=500 or offset<0:
        raise ValueError("Invalid history page")

def history(engine,host_key,*,limit=50,offset=0):
    page(limit,offset)
    params=dict(host=host_key,limit=limit,offset=offset)
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        exists=conn.execute(text("""
            SELECT EXISTS(SELECT 1 FROM managed_hosts WHERE host_key=:host)
                OR EXISTS(SELECT 1 FROM linux_inventory_snapshots WHERE host_key=:host)
        """),params).scalar_one()
        if not exists:
            raise ValueError("Unknown host")
        scans=[dict(r) for r in conn.execute(text("""
            SELECT r.id,r.started_at,r.finished_at,r.trigger,r.status,r.stage,r.error_code,r.snapshot_id,
                CASE WHEN r.status='PARTIAL' THEN a.summary END AS diagnostic_summary,a.status_counts AS diagnostic_counts
            FROM host_scan_runs r LEFT JOIN host_assessments a ON a.scan_run_id=r.id
            WHERE r.host_key=:host ORDER BY r.id DESC LIMIT :limit OFFSET :offset
        """),params).mappings()]
        for scan in scans:
            scan["partial_reasons"]=saved_reasons(scan["status"],scan.pop("diagnostic_summary"),scan.pop("diagnostic_counts"))
        assessments=[dict(r) for r in conn.execute(text("""
            SELECT id,snapshot_id,scan_run_id,assessed_at,status_counts,finding_count,
                   summary->>'distribution' AS distribution,summary->>'release' AS release,
                   summary->>'installed_packages' AS installed_packages,
                   summary->>'packages_without_rules' AS packages_without_rules
            FROM host_assessments WHERE host_key=:host ORDER BY id DESC LIMIT :limit OFFSET :offset
        """),params).mappings()]
    return dict(host_key=host_key,scan_runs=scans,assessments=assessments,limit=limit,offset=offset,
                warning="Missing or UNKNOWN findings do not establish remediation. Counts are rule observations, not unique CVEs.")

def assessment_details(engine,assessment_id,*,cve=None,status=None,version_match=None,finding_view="all",limit=100,offset=0):
    page(limit,offset)
    if cve is not None and not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}",cve):
        raise ValueError("Invalid CVE")
    if status is not None and status not in STATUSES:
        raise ValueError("Invalid status")
    if version_match is not None and version_match not in VERSION_MATCHES:
        raise ValueError("Invalid version match")
    if finding_view not in FINDING_VIEWS:
        raise ValueError("Invalid finding view")
    params=dict(id=assessment_id,limit=limit,offset=offset,cve=cve,status=status,version_match=version_match,finding_view=finding_view)
    where="assessment_id=:id AND (CAST(:cve AS text) IS NULL OR cve=:cve) AND (CAST(:status AS text) IS NULL OR status=:status) AND (CAST(:version_match AS text) IS NULL OR details->>'version_match'=:version_match) AND "+finding_view_predicate()
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        result=dict(conn.execute(text("""
            SELECT id,host_key,snapshot_id,scan_run_id,assessed_at,summary,status_counts,finding_count
            FROM host_assessments WHERE id=:id
        """),params).mappings().one())
        result["matching_count"]=conn.execute(text("SELECT count(*) FROM host_assessment_findings WHERE "+where),params).scalar_one()
        result["findings"]=conn.execute(text("SELECT details FROM host_assessment_findings WHERE "+where+
            " ORDER BY CASE WHEN details->>'version_match' IN ('FIX_NEEDED','FIX_REQUIRES_UBUNTU_PRO','FIX_NEEDED_UBUNTU_PRO','NO_FIX_AVAILABLE','FIX_DEFERRED','WILL_NOT_FIX','FIX_IN_PROGRESS') OR status='VULNERABLE' THEN 0 ELSE 1 END,ordinal LIMIT :limit OFFSET :offset"),params).scalars().all()
    return dict(result,limit=limit,offset=offset)

def cve_history(engine,host_key,cve,*,limit=50,offset=0):
    """Include assessments without this CVE explicitly; absence is not a fix."""
    page(limit,offset)
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}",cve):
        raise ValueError("Invalid CVE")
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        rows=[dict(r) for r in conn.execute(text("""
            WITH selected AS (
                SELECT id,snapshot_id,scan_run_id,assessed_at FROM host_assessments
                WHERE host_key=:host ORDER BY id DESC LIMIT :limit OFFSET :offset
            )
            SELECT s.*, COALESCE(f.findings,'[]'::jsonb) AS findings
            FROM selected s
            LEFT JOIN LATERAL (
                SELECT jsonb_agg(details ORDER BY ordinal) AS findings
                FROM host_assessment_findings WHERE assessment_id=s.id AND cve=:cve
            ) f ON true
            ORDER BY s.id DESC
        """),dict(host=host_key,cve=cve,limit=limit,offset=offset)).mappings()]
    for row in rows:
        row["observation"]="OBSERVED" if row["findings"] else "NOT_OBSERVED"
    return dict(host_key=host_key,cve=cve,observations=rows,limit=limit,offset=offset,
                warning="NOT_OBSERVED does not mean PATCHED; only recorded findings establish their own status.")
