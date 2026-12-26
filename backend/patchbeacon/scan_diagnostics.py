"""Explain PARTIAL using the evidence saved at assessment time."""
from collections import Counter

# Known vendor workflows and conditional version results are not scan failures.
EXPECTED_VERSION_STATES=frozenset((
    "FIX_MET","FIX_REQUIRES_UBUNTU_PRO","FIX_NEEDED_UBUNTU_PRO",
    "VENDOR_INVESTIGATING","NO_FIX_AVAILABLE","FIX_DEFERRED",
    "WILL_NOT_FIX","FIX_IN_PROGRESS",
))
PROVENANCE_REASONS=frozenset((
    "unverified_vendor_product_stream","unverified_package_or_advisory_scope",
))

def expected_limitation(f):
    return (f.get("status")=="UNKNOWN" and f.get("reason") in PROVENANCE_REASONS
            and f.get("version_match") in EXPECTED_VERSION_STATES)

def display_status(status,reasons):
    """Presentation only: preserve the recorded coverage and finding status."""
    if status=="PARTIAL" and reasons and all(r.get("code")=="known_limitations" for r in reasons):
        return "OK_WITH_LIMITATIONS"
    return status


def partial_reasons(report, *, unknown_count=None):
    distro=report.get("distribution")
    release=report.get("release")
    if not distro or not release or "feed_versions" not in report or "scope_rule_sources" not in report:
        return [dict(code="historical_details_missing")]
    names=(distro,) if distro in ("debian","arch") else ("fedora-"+release+"-",) if distro=="fedora" else () if distro in ("kali","manjaro") else ("osv-"+distro,)
    scope=set(report["scope_rule_sources"])
    feeds=[f for f in report["feed_versions"] if any(f["source"]==n or
        (n.endswith("-") and f["source"].startswith(n)) for n in names)]
    scoped=[f for f in feeds if f["source"] in scope]
    reasons=[]
    common=dict(distribution=distro,release=release)
    if not names:
        reasons.append(dict(code="no_native_feed",**common))
    elif not feeds:
        reasons.append(dict(code="feed_missing",expected=list(names),**common))
    elif not scoped:
        reasons.append(dict(code="feed_release_missing",expected=list(names),**common))
    elif not any(f["recently_checked"] for f in scoped):
        reasons.append(dict(code="feed_stale",feeds=[dict(source=f["source"],checked_at=f.get("checked_at")) for f in scoped],**common))
    findings=report.get("findings",[])
    unknown=[f for f in findings if f.get("status")=="UNKNOWN"]
    if unknown_count is None:
        unknown_count=len(unknown)
    expected=[f for f in unknown if expected_limitation(f)]
    unresolved=[f for f in unknown if not expected_limitation(f)]
    if expected:
        # Distinct CVEs within each category; a CVE may span packages and channels.
        grouped={}
        for f in expected:
            group=grouped.setdefault(f["version_match"],dict(count=0,cves=set()))
            group["count"]+=1
            if f.get("cve"):
                group["cves"].add(f["cve"])
        reasons.append(dict(code="known_limitations",count=len(expected),
            unique_cves=len({f["cve"] for f in expected if f.get("cve")}),
            breakdown=[dict(version_match=k,count=v["count"],unique_cves=len(v["cves"]))
                       for k,v in sorted(grouped.items())]))
    remaining=max(len(unresolved),unknown_count-len(expected))
    if remaining:
        groups=Counter(f.get("version_match_reason") or f.get("reason") or "unknown" for f in unresolved)
        reasons.append(dict(code="unknown_findings",count=remaining,
                            breakdown=[dict(reason=k,count=v) for k,v in sorted(groups.items())]))
    if expected:
        pending=[f for f in findings if f.get("version_match")=="FIX_NEEDED" or
                 (f.get("status")=="VULNERABLE" and f.get("version_match") not in
                  EXPECTED_VERSION_STATES-{"FIX_MET"})]
        if pending:
            reasons.append(dict(code="regular_fixes_pending",count=len(pending),
                unique_cves=len({f["cve"] for f in pending if f.get("cve")})))
    obs=report.get("repository_observation")
    if obs is None:
        reasons.append(dict(code="repository_missing"))
    else:
        issues=obs.get("issues") or []
        if issues:
            reasons.append(dict(code="repository_issues",count=len(issues),issues=issues[:50]))
        if obs.get("mode")=="cache_and_live":
            repos=[r for r in obs.get("repositories",[]) if r.get("enabled") is True
                and r.get("kind")!="deb-src" and r.get("live_index_status")!="FETCHED"]
            if repos:
                reasons.append(dict(code="repository_unverified",count=len(repos),
                    repositories=[dict(id=r.get("id"),status=r.get("live_index_status") or "UNKNOWN",
                        origins=[e.get("origin") for e in r.get("endpoints",[]) if e.get("origin")],
                        suite=r.get("suite"),component=r.get("component"),manual_trust=r.get("manual_trust","automatic"),trust_override=bool(r.get("trust_override"))) for r in repos[:50]]))
    return reasons

def saved_reasons(status, summary, counts):
    if status!="PARTIAL":
        return []
    if not isinstance(summary,dict):
        return [dict(code="historical_details_missing")]
    if isinstance(summary.get("partial_reasons"),list) and summary["partial_reasons"]:
        return summary["partial_reasons"]
    reasons=partial_reasons(summary,unknown_count=(counts or {}).get("UNKNOWN",0))
    return reasons or [dict(code="historical_details_missing")]
