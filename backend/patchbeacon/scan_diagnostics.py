"""Explain PARTIAL using the evidence saved at assessment time."""
from collections import Counter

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
    if unknown_count is None:
        unknown_count=sum(f["status"]=="UNKNOWN" for f in report.get("findings",[]))
    if unknown_count:
        groups=Counter(f.get("reason") or "unknown" for f in report.get("findings",[]) if f["status"]=="UNKNOWN")
        reasons.append(dict(code="unknown_findings",count=unknown_count,
                            breakdown=[dict(reason=k,count=v) for k,v in sorted(groups.items())]))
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
