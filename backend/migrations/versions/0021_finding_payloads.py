"""Deduplicate immutable finding content without losing per-scan evidence."""
from alembic import op
from sqlalchemy import text

revision="0021_finding_payloads"
down_revision="0020_incremental_linux_rules"
branch_labels=None
depends_on=None

def upgrade():
    op.execute("""
        CREATE TABLE host_finding_payloads (
            digest bytea PRIMARY KEY CHECK(octet_length(digest)=32),
            details jsonb NOT NULL
        )
    """)
    op.execute("ALTER TABLE host_assessment_findings ADD COLUMN payload_digest bytea")
    # Keys with per-scan observations remain in the reference row. Preserve
    # null and missing keys distinctly, and never modify historical content.
    op.execute("""
        CREATE FUNCTION pb_finding_core(doc jsonb) RETURNS jsonb
        LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
            SELECT doc - ARRAY['package_ordinal','feed_snapshot_id','feed_checked_at',
                               'rule_id','vendor_status_evidence']::text[]
        $$
    """)
    op.execute("""
        CREATE FUNCTION pb_finding_context(doc jsonb) RETURNS jsonb
        LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
            SELECT coalesce(jsonb_object_agg(key,value),'{}'::jsonb)
            FROM jsonb_each(doc)
            WHERE key=ANY(ARRAY['package_ordinal','feed_snapshot_id','feed_checked_at',
                                'rule_id','vendor_status_evidence']::text[])
        $$
    """)
    op.execute("""
        CREATE FUNCTION pb_finding_digest(core jsonb) RETURNS bytea
        LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
            SELECT sha256(convert_to(core::text,'UTF8'))
        $$
    """)
    conn=op.get_bind()
    from patchbeacon.config import load_settings
    from patchbeacon.storage_policy import guard_storage
    settings=load_settings()
    # Existing installations are migrated transactionally in bounded batches.
    ids=conn.execute(text("SELECT id FROM host_assessments ORDER BY id")).scalars().all()
    for aid in ids:
        last=-1
        while True:
            guard_storage(settings,conn)
            upper=conn.execute(text("""
                SELECT max(ordinal) FROM (SELECT ordinal FROM host_assessment_findings
                    WHERE assessment_id=:aid AND ordinal>:last ORDER BY ordinal LIMIT 10000) q
            """),dict(aid=aid,last=last)).scalar_one()
            if upper is None:
                break
            params=dict(aid=aid,last=last,upper=upper)
            conn.execute(text("""
                INSERT INTO host_finding_payloads(digest,details)
                SELECT DISTINCT pb_finding_digest(core),core FROM (
                    SELECT pb_finding_core(details) AS core FROM host_assessment_findings
                    WHERE assessment_id=:aid AND ordinal>:last AND ordinal<=:upper
                ) q ORDER BY 1
                ON CONFLICT(digest) DO NOTHING
            """),params)
            conn.execute(text("""
                UPDATE host_assessment_findings f
                SET payload_digest=p.digest,details=pb_finding_context(f.details)
                FROM host_finding_payloads p
                WHERE f.assessment_id=:aid AND f.ordinal>:last AND f.ordinal<=:upper
                  AND p.digest=pb_finding_digest(pb_finding_core(f.details))
                  AND p.details=pb_finding_core(f.details)
            """),params)
            last=upper
    # An unexpected digest collision aborts the transaction instead of
    # associating the wrong evidence (any unmatched row remains NULL).
    guard_storage(settings,conn)
    op.execute("ALTER TABLE host_assessment_findings ALTER COLUMN payload_digest SET NOT NULL")
    op.execute("""
        ALTER TABLE host_assessment_findings ADD CONSTRAINT fk_finding_payload
        FOREIGN KEY(payload_digest) REFERENCES host_finding_payloads(digest)
    """)
    op.execute("CREATE INDEX ix_finding_payload_digest ON host_assessment_findings(payload_digest)")
    op.execute("""
        CREATE VIEW host_assessment_finding_details AS
        SELECT f.assessment_id,f.ordinal,f.package_ordinal,f.package,f.architecture,
               f.cve,f.status,f.vendor_source,p.details || f.details AS details
        FROM host_assessment_findings f JOIN host_finding_payloads p ON p.digest=f.payload_digest
    """)

def downgrade():
    op.execute("DROP VIEW host_assessment_finding_details")
    op.execute("""
        UPDATE host_assessment_findings f SET details=p.details || f.details
        FROM host_finding_payloads p WHERE p.digest=f.payload_digest
    """)
    op.execute("ALTER TABLE host_assessment_findings DROP COLUMN payload_digest")
    op.execute("DROP TABLE host_finding_payloads")
    op.execute("DROP FUNCTION pb_finding_digest(jsonb)")
    op.execute("DROP FUNCTION pb_finding_context(jsonb)")
    op.execute("DROP FUNCTION pb_finding_core(jsonb)")
