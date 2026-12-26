"""Bound avoidable storage growth without silently deleting historical evidence."""
import logging
import os
from pathlib import Path
from sqlalchemy import text
from .feed_scope import LOCK_ID

LOG=logging.getLogger(__name__)
MIB=1024**2

class StorageLimitReached(RuntimeError):
    """Stop a write-heavy operation before available space becomes critical."""

def filesystem_report(settings):
    # The scratch filesystem may be a small tmpfs. The persistent-storage
    # floor must not make an otherwise empty scratch mount unusable.
    paths={p:"persistent" for p in getattr(settings,"storage_paths",("/",))}
    if Path("/var/lib/postgresql").is_dir():
        paths["/var/lib/postgresql"]="persistent"
    if Path("/tmp").is_dir():
        paths.setdefault("/tmp","temporary")
    result=[]
    for path,kind in paths.items():
        v=os.statvfs(path)
        capacity=v.f_blocks*v.f_frsize
        available=v.f_bavail*v.f_frsize
        minimum=(getattr(settings,"storage_tmp_min_free_mib",128) if kind=="temporary"
                 else getattr(settings,"storage_min_free_mib",5120))
        reserve=max(minimum*MIB,
                    capacity*getattr(settings,"storage_min_free_percent",10)/100)
        result.append(dict(path=path,kind=kind,capacity_bytes=capacity,available_bytes=available,
                           reserve_bytes=int(reserve),below_reserve=available<reserve))
    return result

def guard_storage(settings,conn=None):
    if settings is None:
        return
    for row in filesystem_report(settings):
        if row["below_reserve"]:
            LOG.error("Storage guard: %s has %d MiB available; reserve is %d MiB",
                      row["path"],row["available_bytes"]//MIB,row["reserve_bytes"]//MIB)
            raise StorageLimitReached("Filesystem free space below configured reserve")
    cap=getattr(settings,"storage_max_database_mib",0)
    if conn is not None and cap and conn.execute(text("SELECT pg_database_size(current_database())")).scalar_one()>=cap*MIB:
        LOG.error("Storage guard: configured database size limit reached (%d MiB)",cap)
        raise StorageLimitReached("Database size limit reached")

def storage_report(engine,settings):
    with engine.connect() as conn:
        size=conn.execute(text("SELECT pg_database_size(current_database())")).scalar_one()
        tables=[dict(r) for r in conn.execute(text("""
            SELECT relname AS table_name,pg_total_relation_size(relid) AS total_bytes,
                n_live_tup AS estimated_rows,n_dead_tup AS estimated_dead_rows
            FROM pg_stat_user_tables ORDER BY total_bytes DESC
        """)).mappings()]
        archives=[dict(r) for r in conn.execute(text("""
            SELECT source,count(*) AS snapshots,count(compressed_payload) AS stored_payloads,
                coalesce(sum(octet_length(compressed_payload)),0)::bigint AS payload_bytes
            FROM linux_feed_snapshots GROUP BY source ORDER BY source
        """)).mappings()]
        findings=dict(conn.execute(text("""
            SELECT (SELECT count(*) FROM host_assessment_findings) AS reference_count,
                   (SELECT count(*) FROM host_finding_payloads) AS unique_payload_count,
                   (SELECT pg_total_relation_size('host_assessment_findings')) AS reference_bytes,
                   (SELECT pg_total_relation_size('host_finding_payloads')) AS payload_bytes
        """)).mappings().one())
    return dict(finding_storage=findings,database_bytes=size,database_limit_mib=getattr(settings,"storage_max_database_mib",0),
                retain_linux_feed_payloads=getattr(settings,"retain_linux_feed_payloads",False),
                filesystems=filesystem_report(settings),tables=tables,linux_feed_archives=archives)

def prune_storage(engine,*,apply=False,history_days=None):
    """Explicit cleanup only. Keep newest observations and notification evidence.

    For history cleanup the operator must stop monitoring. Lock all affected
    tables before selecting rows to avoid racing a scan or notification write.
    """
    if history_days is not None and (type(history_days) is not int or history_days<1 or history_days>36500):
        raise ValueError("History retention must be 1..36500 days")
    with engine.begin() as conn:
        conn.execute(text("SET LOCAL lock_timeout='5s'"))
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"),{"id":LOCK_ID})
        archives=dict(conn.execute(text("""
            SELECT count(*) AS payloads,coalesce(sum(octet_length(f.compressed_payload)),0)::bigint AS payload_bytes
            FROM linux_feed_snapshots f
            WHERE f.compressed_payload IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM linux_feed_state s WHERE s.snapshot_id=f.id)
        """)).mappings().one())
        if apply:
            conn.execute(text("""
                UPDATE linux_feed_snapshots f SET compressed_payload=NULL
                WHERE f.compressed_payload IS NOT NULL
                  AND NOT EXISTS (SELECT 1 FROM linux_feed_state s WHERE s.snapshot_id=f.id)
            """))
        counts={}
        if history_days is not None:
            conn.execute(text("""
                LOCK TABLE host_scan_runs,host_assessments,host_finding_payloads,host_assessment_findings,
                    notification_events,linux_inventory_snapshots,linux_inventory_packages
                IN SHARE ROW EXCLUSIVE MODE NOWAIT
            """))
            if conn.execute(text("SELECT EXISTS(SELECT 1 FROM host_scan_runs WHERE status='RUNNING')")).scalar_one():
                raise RuntimeError("Stop monitoring and resolve running scans before history cleanup")
            params={"days":history_days}
            conn.execute(text("""
                CREATE TEMP TABLE pb_prune_assessments ON COMMIT DROP AS
                SELECT a.id FROM host_assessments a
                WHERE a.assessed_at<now()-make_interval(days=>:days)
                  AND EXISTS(SELECT 1 FROM host_assessments newer WHERE newer.host_key=a.host_key AND newer.id>a.id)
                  AND NOT EXISTS(SELECT 1 FROM notification_events e WHERE e.assessment_id=a.id)
            """),params)
            conn.execute(text("""
                CREATE TEMP TABLE pb_prune_runs ON COMMIT DROP AS
                SELECT r.id FROM host_scan_runs r
                WHERE r.finished_at<now()-make_interval(days=>:days) AND r.status<>'RUNNING'
                  AND EXISTS(SELECT 1 FROM host_scan_runs newer WHERE newer.host_key=r.host_key AND newer.id>r.id)
                  AND NOT EXISTS(SELECT 1 FROM host_assessments a WHERE a.scan_run_id=r.id
                    AND NOT EXISTS(SELECT 1 FROM pb_prune_assessments p WHERE p.id=a.id))
            """),params)
            conn.execute(text("""
                CREATE TEMP TABLE pb_prune_inventories ON COMMIT DROP AS
                SELECT i.id FROM linux_inventory_snapshots i
                WHERE i.collected_at<now()-make_interval(days=>:days)
                  AND EXISTS(SELECT 1 FROM linux_inventory_snapshots newer WHERE newer.host_key=i.host_key AND newer.id>i.id)
                  AND NOT EXISTS(SELECT 1 FROM host_scan_runs r WHERE r.snapshot_id=i.id
                    AND NOT EXISTS(SELECT 1 FROM pb_prune_runs p WHERE p.id=r.id))
                  AND NOT EXISTS(SELECT 1 FROM host_assessments a WHERE a.snapshot_id=i.id
                    AND NOT EXISTS(SELECT 1 FROM pb_prune_assessments p WHERE p.id=a.id))
            """),params)
            for table,stage,column in (
                ("host_assessment_findings","pb_prune_assessments","assessment_id"),
                ("host_assessments","pb_prune_assessments","id"),
                ("host_scan_runs","pb_prune_runs","id"),
                ("linux_inventory_packages","pb_prune_inventories","snapshot_id"),
                ("linux_inventory_snapshots","pb_prune_inventories","id")):
                predicate=f"{column} IN (SELECT id FROM {stage})"
                counts[table]=conn.execute(text(f"SELECT count(*) FROM {table} WHERE {predicate}")).scalar_one()
                if apply:
                    conn.execute(text(f"DELETE FROM {table} WHERE {predicate}"))
            orphan="""NOT EXISTS (SELECT 1 FROM host_assessment_findings f WHERE f.payload_digest=p.digest
                AND NOT EXISTS(SELECT 1 FROM pb_prune_assessments a WHERE a.id=f.assessment_id))"""
            counts["host_finding_payloads"]=conn.execute(text("SELECT count(*) FROM host_finding_payloads p WHERE "+orphan)).scalar_one()
            if apply:
                conn.execute(text("DELETE FROM host_finding_payloads p WHERE "+orphan))
        return dict(applied=apply,obsolete_feed_payloads=archives,history_days=history_days,history_rows=counts)
