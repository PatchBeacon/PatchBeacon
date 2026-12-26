"""Supplement Ubuntu OSV with exact-version Canonical OpenVEX observations."""
import re
from urllib.parse import unquote, parse_qs
from .linux_sources import CVE, SourceRule
from .package_matching import Rule
from .validation import strict_json

URL="https://security-metadata.canonical.com/vex/vex-all.tar.xz"
# VEX enumerates many more binary products than OSV. Count the expanded
# stream separately; never extract the archive to the filesystem.
MAX_VEX_TAR_EXPANDED=128*1024**3
REFERENCE_STATES=frozenset(("under_investigation","work_in_progress","deferred","no_fix","will_not_fix"))
RELEASES=dict(zip(
    ("bionic","cosmic","disco","eoan","focal","groovy","hirsute","impish",
     "jammy","kinetic","lunar","mantic","noble","oracular","plucky","questing",
     "resolute","stonking"),
    (f"{y}.{m}" for y in range(18,27) for m in ("04","10"))))

def statement_state(statement):
    status=statement.get("status")
    # Match the publisher's explanatory prefix, not free-form CVE notes.
    notes=str(statement.get("status_notes","")).lower().split("cve notes / justification:",1)[0]
    action=str(statement.get("action_statement","")).lower().split("cve notes / justification:",1)[0]
    if status=="under_investigation":
        if "currently deferred" in notes or "remediation is deferred" in notes:
            return "deferred"
        return "under_investigation"
    if status=="affected":
        if "decided to not fix it" in action or "decided not to fix" in action:
            return "will_not_fix"
        if any(phrase in notes+" "+action for phrase in
               ("work in progress","currently being worked on","being actively worked on",
                "awaiting publishing","awaiting publication")):
            return "work_in_progress"
        return "no_fix"
    return None

def source_product(purl):
    if not isinstance(purl,str) or len(purl)>4096:
        return None
    match=re.fullmatch(r"pkg:deb/ubuntu/([^/@?#]+)@([^?#]+)\?([^#]+)",purl)
    if not match:
        return None
    qualifiers=parse_qs(match[3],keep_blank_values=True)
    if qualifiers.get("arch")!=["source"] or len(qualifiers.get("distro",[]))!=1:
        return None
    channel=qualifiers["distro"][0]
    release=RELEASES.get(channel.rsplit("/",1)[-1])
    name,version=unquote(match[1]),unquote(match[2])
    if not release or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*",name) or not re.fullmatch(r"[A-Za-z0-9.+:~\-]+",version):
        return None
    return release,channel,name,version

def record_rules(record,*,scopes=None):
    if not isinstance(record,dict):
        raise ValueError("Invalid VEX record")
    meta=record.get("metadata",record)
    if not isinstance(meta,dict) or meta.get("author")!="Canonical Ltd.":
        return
    identifier=str(meta.get("@id","")).rstrip("/").rsplit("/",1)[-1].removesuffix(".json")
    if not CVE.fullmatch(identifier):
        return
    seen=set()
    for statement in record.get("statements",[]):
        if not isinstance(statement,dict) or not isinstance(statement.get("vulnerability"),dict) or statement["vulnerability"].get("name")!=identifier:
            continue
        state=statement_state(statement)
        if state is None:
            continue
        for product in statement.get("products",[]):
            parsed=source_product(product.get("@id")) if isinstance(product,dict) else None
            if not parsed:
                continue
            release,channel,name,version=parsed
            if scopes is not None and ("ubuntu",release) not in scopes:
                continue
            key=(release,channel,name,version,state)
            if key in seen:
                continue
            seen.add(key)
            yield SourceRule(Rule(identifier,"ubuntu",release,name,"source",state,
                source="https://ubuntu.com/security/"+identifier,
                observed_affected_version=version,scope_key="UbuntuVEX|distro="+channel),
                {"vex_status":statement["status"],"vendor_state":state,"product":product["@id"],
                 "published":statement.get("timestamp"),"modified":meta.get("timestamp")})

def archive_rules(payload,*,scopes=None):
    from .osv_sources import archive_records
    for raw in archive_records(payload,tar_expanded_limit=MAX_VEX_TAR_EXPANDED):
        yield from record_rules(strict_json(raw),scopes=scopes)

def lookup_key(ordinal,rule):
    scope=rule.scope_key or ""
    if "|distro=" not in scope:
        return None
    return ordinal,rule.cve,rule.release,rule.package,scope.split("|distro=",1)[1]
