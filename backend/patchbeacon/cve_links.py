"""Links to source advisories and distribution CVE records."""
import re
from urllib.parse import urlsplit, urlencode
from sqlalchemy import text

CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
WID=re.compile(r"WID-SEC-(?:W-)?[0-9]{4}-[0-9]+",re.I)
TRACKERS={
    "debian":"https://security-tracker.debian.org/tracker/{}",
    "ubuntu":"https://ubuntu.com/security/{}",
    "rhel":"https://access.redhat.com/security/cve/{}",
    "sles":"https://www.suse.com/security/cve/{}.html",
    "opensuse":"https://www.suse.com/security/cve/{}.html",
    "arch":"https://security.archlinux.org/{}",
    "rocky":"https://errata.rockylinux.org/cves/{}",
    "fedora":"https://bugzilla.redhat.com/show_bug.cgi?id={}",
}
def https_url(value):
    if not isinstance(value,str) or len(value)>2048 or any(ord(c)<33 or ord(c)==127 or c=="\\" for c in value):
        return None
    try:
        p=urlsplit(value)
        if p.scheme!="https" or not p.hostname or p.username or p.password or p.port not in (None,443):
            return None
        return value
    except ValueError:
        return None

def cert_page(tracking_id,source_url,references,aliases):
    source=https_url(source_url)
    if not source or urlsplit(source).hostname!="wid.cert-bund.de":
        return None
    for ref in references if isinstance(references,list) else []:
        if not isinstance(ref,dict):
            continue
        url=https_url(ref.get("url"))
        if url and urlsplit(url).hostname=="wid.cert-bund.de" and urlsplit(url).path.startswith("/portal/wid/"):
            if ref.get("category")=="self":
                return url
    ids=[tracking_id]
    for alias in aliases if isinstance(aliases,list) else []:
        if isinstance(alias,dict):
            ids.append(alias.get("text"))
    for value in ids:
        if isinstance(value,str) and WID.fullmatch(value):
            return "https://wid.cert-bund.de/portal/wid/securityadvisory?"+urlencode({"name":value.upper().replace("WID-SEC-W-","WID-SEC-")})
    return None

def distribution_link(cve,distro,release=None,advisory_id=None):
    if not CVE.fullmatch(cve):
        raise ValueError("Invalid CVE")
    if distro in TRACKERS:
        return TRACKERS[distro].format(cve)
    if distro=="almalinux" and isinstance(release,str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?",release):
        if isinstance(advisory_id,str) and re.fullmatch(r"ALSA-[0-9]{4}[:-][0-9]+",advisory_id):
            return "https://errata.almalinux.org/"+release.split(".")[0]+"/"+advisory_id.replace(":","-")+".html"
    return None

def links_for_cve(engine,cve,*,assessment_id=None):
    if not CVE.fullmatch(cve):
        raise ValueError("Invalid CVE")
    with engine.connect() as conn:
        advisories=conn.execute(text("""
            SELECT DISTINCT ON (a.id) a.tracking_id,p.name AS provider,r.source_url,
                r.raw_document->'document'->'references' AS refs,
                r.raw_document->'document'->'tracking'->'aliases' AS aliases
            FROM revision_vulnerabilities v JOIN advisory_revisions r ON r.id=v.revision_id
            JOIN advisories a ON a.id=r.advisory_id JOIN providers p ON p.id=a.provider_id
            WHERE v.cve_id=:cve ORDER BY a.id,r.release_date DESC,r.id DESC LIMIT 200
        """),dict(cve=cve)).mappings().all()
        distros=conn.execute(text("""
            SELECT DISTINCT r.distribution,r.release,r.details->>'advisory_id' AS advisory_id,
                r.rule->>'source' AS rule_url
            FROM linux_package_rules r JOIN linux_feed_state s ON s.source=r.source AND s.snapshot_id=r.snapshot_id
            WHERE r.cve=:cve ORDER BY r.distribution,r.release,advisory_id,rule_url LIMIT 500
        """),dict(cve=cve)).mappings().all()
        historical=[]
        if assessment_id is not None:
            historical=conn.execute(text("""
                SELECT DISTINCT details->'rule'->>'distribution' AS distribution,
                    details->'rule'->>'release' AS release,
                    details->'rule'->>'source' AS rule_url
                FROM host_assessment_findings WHERE assessment_id=:id AND cve=:cve
                LIMIT 200
            """),dict(id=assessment_id,cve=cve)).mappings().all()
    distros=list(distros)
    for row in historical:
        item=dict(row,advisory_id=None)
        url=https_url(item["rule_url"])
        if url and urlsplit(url).hostname in ("osv.dev","bodhi.fedoraproject.org"):
            item["advisory_id"]=urlsplit(url).path.rsplit("/",1)[-1].replace("%3A",":").replace("%3a",":")
        distros.append(item)
    result=[]
    seen=set()
    def append(kind,label,url,**extra):
        url=https_url(url)
        if url and (kind,url,label) not in seen:
            seen.add((kind,url,label))
            result.append(dict(kind=kind,label=label,url=url,**extra))
    for row in advisories:
        cert=cert_page(row["tracking_id"],row["source_url"],row["refs"],row["aliases"])
        source=https_url(row["source_url"])
        if source and urlsplit(source).hostname=="wid.cert-bund.de":
            append("cert",row["tracking_id"],cert or source,provider=row["provider"],format="web" if cert else "csaf")
        else:
            append("advisory",row["tracking_id"],source,provider=row["provider"],format="csaf")
    for row in distros:
        distro=row["distribution"]
        url=distribution_link(cve,distro,row["release"],row["advisory_id"])
        append("distribution",distro,url,distribution=distro,format="advisory" if distro=="almalinux" else "web")
        if distro in ("fedora","almalinux"):
            fallback=https_url(row["rule_url"])
            if fallback and urlsplit(fallback).hostname in ("bodhi.fedoraproject.org","osv.dev"):
                append("distribution_advisory",row["advisory_id"] or distro,fallback,distribution=distro,format="advisory")
    return result
