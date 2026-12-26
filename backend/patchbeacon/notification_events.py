"""Record milestones transactionally with managed assessments.

An unknown observation cannot close a vulnerability. Events distinguish
publisher statements, verified artifacts and confirmed applicability.
"""
import hashlib
import json
from sqlalchemy import text, bindparam
from sqlalchemy.dialects.postgresql import JSONB
from .linux_versions import compare_versions

KINDS=("CVE_CANDIDATE","VULNERABLE","CSAF_VENDOR_FIX_REPORTED","DISTRO_FIX_REPORTED",
       "REPOSITORY_PACKAGE_VERIFIED","REPOSITORY_FIX_AVAILABLE","PATCHED")
CANDIDATE_REASONS={"unverified_package_or_advisory_scope","unverified_vendor_product_stream",
                   "upstream_candidate_only","no_version_boundary"}

def fingerprint(values):
    return hashlib.sha256(json.dumps(values,sort_keys=True,separators=(",",":")).encode()).hexdigest()

def milestones(host_key,report):
    seen=set()
    for f in report["findings"]:
        rule=f["rule"]
        if f["status"]=="UNKNOWN" and f["reason"] not in CANDIDATE_REASONS:
            continue
        if rule.get("architecture") and rule["architecture"]!=f["architecture"]:
            continue
        if rule.get("variant") and rule["variant"]!=report.get("variant"):
            continue
        if rule["distribution"]==report["distribution"]:
            release=report["release"].split(".")[0] if rule.get("release_scope")=="major" else report["release"]
            if rule["release"]!=release:
                continue
        else:
            if f["reason"]!="upstream_candidate_only":
                continue
        # Do not alert on an UNKNOWN finding whose comparable installed version
        # already meets this rule's fix boundary, or an explicitly unaffected rule.
        installed=f.get("installed_source_version") if rule["package_kind"]=="source" else f["installed_version"]
        fixed=f.get("fixed_version")
        below=False
        if fixed and installed and rule["distribution"]==report["distribution"]:
            try:
                below=compare_versions(report["family"],installed,fixed)<0
            except (ValueError,TypeError,OSError,RuntimeError):
                pass
        scope=fingerprint([host_key,f["cve"],f["package"],f["architecture"],f["vendor_source"],
                           rule["distribution"],rule["release"],rule.get("variant"),rule.get("scope_key"),
                           rule["package_kind"],rule["package"]])
        base=dict(host_key=host_key,cve=f["cve"],package=f["package"],architecture=f["architecture"],
                  installed_version=f["installed_version"],installed_source_version=f.get("installed_source_version"),
                  fixed_version=fixed,distribution=report["distribution"],release=report["release"],
                  vendor_source=f["vendor_source"],scope_id=scope,assessment_status=str(f["status"]),
                  feed_snapshot_id=f["feed_snapshot_id"],scope_key=rule.get("scope_key"),
                  fix_channel=f.get("fix_channel"),version_match=f.get("version_match"))
        events=[]
        if f["status"]=="VULNERABLE":
            events.append(("VULNERABLE",None,{}))
        elif f["status"]=="UNKNOWN" and rule["state"]!="not_affected" and (not fixed or below or
                   f["reason"]=="upstream_candidate_only"):
            events.append(("CVE_CANDIDATE",None,{"reason":f["reason"]}))
        if f["status"] in ("UNKNOWN","VULNERABLE") and (below or not fixed):
            if rule["state"]=="fixed" and fixed and below:
                events.append(("DISTRO_FIX_REPORTED",fixed,{"scope_verified":rule.get("scope_verified",False)}))
            for ref in report.get("csaf_references",{}).get(f["cve"],[]):
                if ref.get("vendor_fix_reported"):
                    # CSAF CVE correlation alone never verifies product applicability.
                    events.append(("CSAF_VENDOR_FIX_REPORTED",[ref["provider"],ref["tracking_id"]],
                                   {"advisory":ref,"product_applicability":"UNVERIFIED"}))
            repository=f.get("repository_intelligence",{})
            if repository.get("status")=="VERIFIED_PACKAGE_AVAILABLE":
                for row in repository.get("matching_candidates",[]):
                    if row.get("observation")=="live" and row.get("artifact_status")=="VERIFIED" and row.get("configured_enabled"):
                        events.append(("REPOSITORY_PACKAGE_VERIFIED",[fixed,row["version"],row["repository_id"]],
                            {"candidate_version":row["version"],"repository_id":row["repository_id"],
                             "cve_applicability":"UNVERIFIED_BY_SIGNATURE"}))
            if f["status"]=="VULNERABLE" and f.get("repository_fix")=="AVAILABLE":
                events.append(("REPOSITORY_FIX_AVAILABLE",fixed,{}))
        if f["status"]=="PATCHED":
            events.append(("PATCHED",f["installed_version"],{}))
        for kind,version,extra in events:
            key=fingerprint([scope,kind,version])
            if key not in seen:
                seen.add(key)
                yield dict(event_key=key,kind=kind,cve=f["cve"],payload=dict(base,**extra))

def record_events(conn,assessment_id,host_key,report):
    query=text("""
        INSERT INTO notification_events(event_key,assessment_id,host_key,kind,cve,payload)
        VALUES (:event_key,:assessment,:host,:kind,:cve,:payload)
        ON CONFLICT(event_key) DO NOTHING
    """).bindparams(bindparam("payload",type_=JSONB))
    count=0
    for event in milestones(host_key,report):
        if event["kind"]=="PATCHED":
            # Never report resolution on a first scan. Nor if another rule
            # in the same report still states that package/CVE is vulnerable.
            p=event["payload"]
            if any(f["status"]=="VULNERABLE" and f["package"]==p["package"] and
                   f["architecture"]==p["architecture"] and f["cve"]==p["cve"] for f in report["findings"]):
                continue
            if not conn.execute(text("""
                SELECT EXISTS(SELECT 1 FROM notification_events
                    WHERE host_key=:host AND kind='VULNERABLE' AND cve=:cve
                      AND payload->>'scope_id'=:scope)
            """),dict(host=host_key,cve=event["cve"],scope=p["scope_id"])).scalar_one():
                continue
        count+=conn.execute(query,dict(event,assessment=assessment_id,host=host_key)).rowcount
    return count
