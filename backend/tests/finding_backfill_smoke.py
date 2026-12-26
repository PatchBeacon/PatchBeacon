"""Verify conversion of pre-0021 finding JSON and a lossless downgrade."""
import argparse
from sqlalchemy import text,bindparam
from sqlalchemy.dialects.postgresql import JSONB
from patchbeacon.config import load_settings
from patchbeacon.database import make_engine

HOST="finding-backfill-ci"
BASE=dict(package_ordinal=0,package="openssl",architecture="amd64",cve="CVE-2099-9876",
          status="UNKNOWN",vendor_source="fixture",installed_version="1",
          fixed_version="2",version_match="FIX_NEEDED",nullable_field=None)
FINDINGS=[dict(BASE,feed_snapshot_id=1,feed_checked_at="2026-01-01",rule_id=42),
          dict(BASE,feed_snapshot_id=2,feed_checked_at="2026-01-02",rule_id=43,vendor_status_evidence=None),
          dict(BASE,feed_snapshot_id=2,installed_version="2",version_match="FIX_MET")]

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("phase",choices=["seed","verify","verify-legacy","cleanup"])
    phase=parser.parse_args().phase
    engine=make_engine(load_settings().database_url)
    try:
        with engine.begin() as conn:
            if phase=="seed":
                sid=conn.execute(text("""
                    INSERT INTO linux_inventory_snapshots(host_key,distribution,release,family,architecture,running_kernel,details)
                    VALUES (:host,'debian','12','deb','x86_64','6.1','{}'::jsonb) RETURNING id
                """),{"host":HOST}).scalar_one()
                for f in FINDINGS:
                    aid=conn.execute(text("""
                        INSERT INTO host_assessments(host_key,snapshot_id,assessed_at,summary,status_counts,finding_count)
                        VALUES (:host,:sid,now(),'{}'::jsonb,jsonb_build_object('UNKNOWN',1),1) RETURNING id
                    """),dict(host=HOST,sid=sid)).scalar_one()
                    conn.execute(text("""
                        INSERT INTO host_assessment_findings(assessment_id,ordinal,package_ordinal,package,architecture,cve,status,vendor_source,details)
                        VALUES (:aid,0,0,'openssl','amd64','CVE-2099-9876','UNKNOWN','fixture',:details)
                    """).bindparams(bindparam("details",type_=JSONB)),dict(aid=aid,details=f))
            elif phase in ("verify","verify-legacy"):
                table="host_assessment_finding_details" if phase=="verify" else "host_assessment_findings"
                rows=conn.execute(text(f"""
                    SELECT f.details FROM {table} f JOIN host_assessments a ON a.id=f.assessment_id
                    WHERE a.host_key=:host ORDER BY a.id
                """),{"host":HOST}).scalars().all()
                assert rows==FINDINGS,(phase,rows)
                if phase=="verify":
                    keys=conn.execute(text("""
                        SELECT f.payload_digest FROM host_assessment_findings f JOIN host_assessments a ON a.id=f.assessment_id
                        WHERE a.host_key=:host ORDER BY a.id
                    """),{"host":HOST}).scalars().all()
                    assert keys[0]==keys[1] and keys[1]!=keys[2]
            else:
                params={"host":HOST}
                conn.execute(text("DELETE FROM host_assessment_findings WHERE assessment_id IN (SELECT id FROM host_assessments WHERE host_key=:host)"),params)
                conn.execute(text("DELETE FROM host_assessments WHERE host_key=:host"),params)
                conn.execute(text("DELETE FROM linux_inventory_snapshots WHERE host_key=:host"),params)
                conn.execute(text("DELETE FROM host_finding_payloads p WHERE NOT EXISTS(SELECT 1 FROM host_assessment_findings f WHERE f.payload_digest=p.digest)"))
            print("FINDING_BACKFILL_"+phase.upper()+"_OK")
    finally:
        engine.dispose()

if __name__=="__main__":
    main()
