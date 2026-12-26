"""Stream a scoped projection and keep unchanged rule rows in PostgreSQL."""
from dataclasses import asdict
import logging
from psycopg.types.json import Jsonb
from sqlalchemy import text
from .storage_policy import guard_storage

LOG=logging.getLogger(__name__)

def replace_projection(conn,name,snapshot_id,items,settings=None):
    """Atomically reconcile the multiset of rules without rewriting identical rows.

    The staging tables are session-local and dropped on commit. Fingerprints
    accelerate pairing; full JSONB equality still verifies each paired row.
    The persisted snapshot_id is the snapshot in which the row last changed.
    """
    guard_storage(settings,conn)
    conn.execute(text("""
        CREATE TEMP TABLE pb_incoming_rules (
            seq bigint,distribution text,release text,package text,cve text,
            package_kind text,rule jsonb,details jsonb
        ) ON COMMIT DROP
    """))
    count=0
    # Native COPY avoids millions of INSERT parameters and staging is not WAL
    # logged. During COPY only filesystem checks use the connection-free guard.
    with conn.connection.driver_connection.cursor() as cursor:
        with cursor.copy("""
            COPY pb_incoming_rules (seq,distribution,release,package,cve,package_kind,rule,details) FROM STDIN
        """) as copy:
            for count,item in enumerate(items,1):
                r=item.rule
                copy.write_row((count,r.distribution,r.release,r.package,r.cve,r.package_kind,
                                Jsonb(asdict(r)),Jsonb(item.raw)))
                if count%1000==0:
                    guard_storage(settings)
                if count%100000==0:
                    LOG.info("Linux feed %s staged %d rules",name,count)
    guard_storage(settings,conn)
    # Include the materialized matching columns as well as the raw evidence.
    # Row numbers retain duplicates and avoid many-to-many joins.
    fingerprint="sha256(convert_to(jsonb_build_array(distribution,release,package,cve,package_kind,rule,details)::text,'UTF8'))"
    conn.execute(text("""
        CREATE TEMP TABLE pb_incoming_keys ON COMMIT DROP AS
        SELECT seq,fingerprint,row_number() OVER (PARTITION BY fingerprint ORDER BY seq) AS n
        FROM (SELECT seq,"""+fingerprint+""" AS fingerprint FROM pb_incoming_rules) q
    """))
    guard_storage(settings,conn)
    conn.execute(text("""
        CREATE TEMP TABLE pb_current_keys ON COMMIT DROP AS
        SELECT id,fingerprint,row_number() OVER (PARTITION BY fingerprint ORDER BY id) AS n
        FROM (SELECT id,"""+fingerprint+""" AS fingerprint FROM linux_package_rules WHERE source=:source) q
    """),{"source":name})
    guard_storage(settings,conn)
    for table in ("pb_incoming_rules","pb_incoming_keys","pb_current_keys"):
        conn.execute(text("ANALYZE "+table))
    conn.execute(text("""
        CREATE TEMP TABLE pb_rule_keep ON COMMIT DROP AS
        SELECT e.id,i.seq
        FROM pb_current_keys e JOIN pb_incoming_keys i USING(fingerprint,n)
        JOIN linux_package_rules r ON r.id=e.id
        JOIN pb_incoming_rules p ON p.seq=i.seq
        WHERE r.distribution=p.distribution AND r.release=p.release AND r.package=p.package
          AND r.cve=p.cve AND r.package_kind=p.package_kind AND r.rule=p.rule AND r.details=p.details
    """))
    # Bound large write statements and recheck reserves between batches.
    guard_storage(settings,conn)
    for statement in (
        "CREATE INDEX ON pb_rule_keep(id)",
        "CREATE INDEX ON pb_rule_keep(seq)",
        "CREATE INDEX ON pb_incoming_rules(seq)",
    ):
        conn.execute(text(statement))
        guard_storage(settings,conn)
    conn.execute(text("ANALYZE pb_rule_keep"))
    conn.execute(text("ANALYZE pb_incoming_rules"))
    removed=inserted=0
    batch_size=20000
    bounds=conn.execute(text("""
        SELECT max(id) FROM (
            SELECT id,(row_number() OVER (ORDER BY id)-1)/:batch_size AS batch
            FROM pb_current_keys
        ) q GROUP BY batch ORDER BY batch
    """),{"batch_size":batch_size}).scalars().all()
    lower=0
    for upper in bounds:
        guard_storage(settings,conn)
        removed+=conn.execute(text("""
            DELETE FROM linux_package_rules r WHERE r.source=:source
              AND r.id>:lower AND r.id<=:upper
              AND NOT EXISTS(SELECT 1 FROM pb_rule_keep k WHERE k.id=r.id)
        """),dict(source=name,lower=lower,upper=upper)).rowcount
        lower=upper
    for lower in range(0,count,batch_size):
        guard_storage(settings,conn)
        inserted+=conn.execute(text("""
            INSERT INTO linux_package_rules(source,snapshot_id,distribution,release,package,cve,package_kind,rule,details)
            SELECT :source,:snapshot,distribution,release,package,cve,package_kind,rule,details
            FROM pb_incoming_rules p WHERE p.seq>:lower AND p.seq<=:upper
              AND NOT EXISTS(SELECT 1 FROM pb_rule_keep k WHERE k.seq=p.seq)
        """),dict(source=name,snapshot=snapshot_id,lower=lower,upper=lower+batch_size)).rowcount
    guard_storage(settings,conn)
    LOG.info("Linux feed %s reconciled: %d retained, %d removed, %d inserted",
             name,count-inserted,removed,inserted)
    return inserted
