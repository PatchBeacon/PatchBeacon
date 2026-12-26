"""Conservative distribution-scoped matching with native comparator injection."""
from dataclasses import dataclass
from enum import StrEnum
from typing import Callable
from .linux_inventory import Distribution, Package
from .ubuntu_channels import fix_channel, RESTRICTED, restricted_fix_met

class Status(StrEnum):
    VULNERABLE = "VULNERABLE"
    PATCHED = "PATCHED"
    NOT_AFFECTED = "NOT_AFFECTED"
    UNKNOWN = "UNKNOWN"

class FixAvailability(StrEnum):
    AVAILABLE = "AVAILABLE"
    NOT_AVAILABLE = "NOT_AVAILABLE"
    UNKNOWN = "UNKNOWN"

@dataclass(frozen=True)
class Rule:
    cve: str
    distribution: str
    release: str
    package: str
    package_kind: str
    state: str
    fixed_version: str | None = None
    architecture: str | None = None
    # True only after validating product stream, repository provenance, and
    # any conditions in the original vendor data.
    scope_verified: bool = False
    source: str = ""
    observed_affected_version: str | None = None
    variant: str | None = None
    release_scope: str = "exact"
    scope_key: str | None = None

@dataclass(frozen=True)
class Finding:
    status: Status
    repository_fix: FixAvailability
    reason: str

def evaluate(distro: Distribution, package: Package, rule: Rule,
             compare: Callable[[str, str], int],
             *, origin_verified: bool = False,
             candidate_version: str | None = None,
             candidate_scope_verified: bool = False,
             repository_checked: bool = False,
             verified_scopes: tuple[str, ...] = ()) -> Finding:
    unknown = FixAvailability.UNKNOWN
    release = distro.release.split(".", 1)[0] if rule.release_scope == "major" else distro.release
    if rule.release_scope not in ("major", "exact") or distro.id != rule.distribution or release != rule.release:
        return Finding(Status.UNKNOWN, unknown, "distribution_scope_mismatch")
    if rule.variant and rule.variant != distro.variant:
        return Finding(Status.UNKNOWN, unknown, "distribution_variant_mismatch")
    if rule.architecture and rule.architecture != package.architecture:
        return Finding(Status.UNKNOWN, unknown, "architecture_mismatch")
    if rule.scope_key and rule.scope_key not in verified_scopes:
        return Finding(Status.UNKNOWN, unknown, "unverified_vendor_product_stream")
    if not rule.scope_verified or not origin_verified:
        return Finding(Status.UNKNOWN, unknown, "unverified_package_or_advisory_scope")
    if rule.package_kind == "source" and distro.family == "deb":
        name, installed = package.source_name, package.source_version
    elif rule.package_kind == "binary":
        name, installed = package.name, package.version
    else:
        return Finding(Status.UNKNOWN, unknown, "unsupported_package_scope")
    if name != rule.package or not installed:
        return Finding(Status.UNKNOWN, unknown, "package_scope_mismatch")
    if rule.state == "not_affected":
        return Finding(Status.NOT_AFFECTED, unknown, "vendor_not_affected")
    if rule.state not in ("affected", "fixed"):
        return Finding(Status.UNKNOWN, unknown, "vendor_status_unknown")
    try:
        if not rule.fixed_version:
            if rule.state == "affected" and rule.observed_affected_version and compare(installed, rule.observed_affected_version) == 0:
                return Finding(Status.VULNERABLE, unknown, "vendor_observed_affected_version")
            return Finding(Status.UNKNOWN, unknown, "no_version_boundary")
        if compare(installed, rule.fixed_version) >= 0:
            return Finding(Status.PATCHED, unknown, "installed_version_meets_vendor_fix")
        if rule.observed_affected_version and compare(installed, rule.observed_affected_version) != 0:
            return Finding(Status.UNKNOWN, unknown, "outside_observed_affected_version")
        availability = unknown
        if repository_checked and candidate_scope_verified:
            if candidate_version is None:
                availability = FixAvailability.NOT_AVAILABLE
            else:
                try:
                    availability = (FixAvailability.AVAILABLE
                                    if compare(candidate_version, rule.fixed_version) >= 0
                                    else FixAvailability.NOT_AVAILABLE)
                except (ValueError, OSError, RuntimeError):
                    availability = unknown
        return Finding(Status.VULNERABLE, availability, "installed_version_below_vendor_fix")
    except (ValueError, OSError, RuntimeError):
        return Finding(Status.UNKNOWN, unknown, "version_comparison_failed")


VENDOR_STATES={
    "under_investigation":("VENDOR_INVESTIGATING","vendor_investigating"),
    "no_fix":("NO_FIX_AVAILABLE","vendor_no_fix"),
    "deferred":("FIX_DEFERRED","vendor_fix_deferred"),
    "will_not_fix":("WILL_NOT_FIX","vendor_will_not_fix"),
    "work_in_progress":("FIX_IN_PROGRESS","vendor_fix_in_progress"),
}
VERSION_MATCHES=("FIX_NEEDED","FIX_MET","FIX_REQUIRES_UBUNTU_PRO","FIX_NEEDED_UBUNTU_PRO",
                 "VERSION_UNDETERMINED","VENDOR_STATUS_UNCLEAR",
                 *(value[0] for value in VENDOR_STATES.values()))

def version_match_detail(distro,package,rule,compare,*,vendor_state=None):
    """Return conditional version status and a specific reason, not proof."""
    if not rule.fixed_version:
        # Validate scope and package identity before interpreting missing fixes.
        release=distro.release.split(".",1)[0] if rule.release_scope=="major" else distro.release
        if rule.release_scope not in ("major","exact") or distro.id!=rule.distribution or release!=rule.release:
            return "VERSION_UNDETERMINED","distribution_scope_mismatch"
        if rule.variant and rule.variant!=distro.variant:
            return "VERSION_UNDETERMINED","distribution_variant_mismatch"
        if rule.architecture and rule.architecture!=package.architecture:
            return "VERSION_UNDETERMINED","architecture_mismatch"
        if rule.package_kind=="source" and distro.family=="deb":
            name,installed=package.source_name,package.source_version
        elif rule.package_kind=="binary":
            name,installed=package.name,package.version
        else:
            return "VERSION_UNDETERMINED","unsupported_package_scope"
        if not installed:
            return "VERSION_UNDETERMINED","installed_source_version_missing" if rule.package_kind=="source" else "installed_version_missing"
        if name!=rule.package:
            return "VERSION_UNDETERMINED","package_scope_mismatch"
        if vendor_state in VENDOR_STATES:
            return VENDOR_STATES[vendor_state]
        if rule.state=="affected" and rule.scope_verified:
            try:
                if not rule.observed_affected_version or compare(installed,rule.observed_affected_version)==0:
                    return VENDOR_STATES["no_fix"]
            except (ValueError,OSError,RuntimeError):
                return "VERSION_UNDETERMINED","version_comparison_failed"
            return "VERSION_UNDETERMINED","outside_observed_affected_version"
        if rule.state=="unknown":
            return "VENDOR_STATUS_UNCLEAR","vendor_status_unavailable"
        return "VERSION_UNDETERMINED","no_fixed_version"
    if rule.state not in ("fixed","affected"):
        return "VERSION_UNDETERMINED","vendor_status_unknown"
    # This comparison assumes provenance and stream; the actual finding does not.
    result=evaluate(distro,package,rule,compare,origin_verified=True,
        verified_scopes=(rule.scope_key,) if rule.scope_key else ())
    channel=fix_channel(rule)
    if result.status==Status.VULNERABLE:
        if channel in RESTRICTED:
            return "FIX_REQUIRES_UBUNTU_PRO","ubuntu_pro_fix_channel_required"
        return "FIX_NEEDED",result.reason
    if result.status==Status.PATCHED:
        installed=package.source_version if rule.package_kind=="source" else package.version
        if channel in RESTRICTED and not restricted_fix_met(installed,rule.fixed_version,channel,compare):
            return "VERSION_UNDETERMINED","ubuntu_pro_installed_stream_unconfirmed"
        return "FIX_MET",result.reason
    if result.reason=="package_scope_mismatch":
        if rule.package_kind=="source" and not package.source_version:
            return "VERSION_UNDETERMINED","installed_source_version_missing"
        if rule.package_kind=="binary" and not package.version:
            return "VERSION_UNDETERMINED","installed_version_missing"
    return "VERSION_UNDETERMINED",result.reason

def version_match(distro,package,rule,compare):
    return version_match_detail(distro,package,rule,compare)[0]
