"""Content-addressed immutable finding bodies plus per-assessment references."""
import logging
from psycopg.types.json import Jsonb
from sqlalchemy import text
from .storage_policy import guard_storage

LOG=logging.getLogger(__name__)

def store_findings(conn,assessment_id,findings,settings=None):
    if not findings:
        return
    guard_storage(settings,conn)
    conn.execute(text("""
        CREATE TEMP TABLE pb_assessment_incoming (
            ordinal integer NOT NULL, details jsonb NOT NULL
        ) ON COMMIT DROP
    """))
    # Avoid a network round trip per finding. All writes remain in the
    # surrounding assessment transaction, including notification events.
    with conn.connection.driver_connection.cursor() as cursor:
        with cursor.copy("COPY pb_assessment_incoming(ordinal,details) FROM STDIN") as copy:
            for ordinal,finding in enumerate(findings):
                copy.write_row((ordinal,Jsonb(finding)))
                if ordinal%1000==0:
                    guard_storage(settings)
    guard_storage(settings,conn)
    # Consistent lock order across hosts avoids interleaved insert conflicts.
    inserted=conn.execute(text("""
        INSERT INTO host_finding_payloads(digest,details)
        SELECT DISTINCT pb_finding_digest(core),core
        FROM (SELECT pb_finding_core(details) AS core FROM pb_assessment_incoming) q
        ORDER BY 1
        ON CONFLICT(digest) DO NOTHING
    """)).rowcount
    guard_storage(settings,conn)
    refs=conn.execute(text("""
        INSERT INTO host_assessment_findings(assessment_id,ordinal,package_ordinal,package,
            architecture,cve,status,vendor_source,details,payload_digest)
        SELECT :id,s.ordinal,(s.details->>'package_ordinal')::integer,s.details->>'package',
            s.details->>'architecture',s.details->>'cve',s.details->>'status',
            s.details->>'vendor_source',pb_finding_context(s.details),p.digest
        FROM pb_assessment_incoming s JOIN host_finding_payloads p
          ON p.digest=pb_finding_digest(pb_finding_core(s.details))
          AND p.details=pb_finding_core(s.details)
    """),{"id":assessment_id}).rowcount
    if refs!=len(findings):
        raise RuntimeError("Finding payload resolution incomplete")
    guard_storage(settings,conn)
    conn.execute(text("DROP TABLE pb_assessment_incoming"))
    LOG.info("Assessment %d: %d finding references, %d new distinct payloads",
             assessment_id,refs,inserted)
