"""Disposable CI browser smoke: Apache -> Uvicorn -> PostgreSQL 18."""
from datetime import datetime, timezone
from pathlib import Path
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import httpx
from playwright.sync_api import sync_playwright, expect
from sqlalchemy import text
from patchbeacon.api_auth import create_user
from patchbeacon.assessment_history import persist_assessment
from patchbeacon.database import make_engine

BASE="https://127.0.0.1:8443"
XSS='<img src=x onerror="window.pwned=1">'

def seed(password):
    engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
    try:
        for role in ("admin","viewer","operator"):
            create_user(engine,"browser-"+role,password,role)
        with engine.begin() as conn:
            sid=conn.execute(text("""
                SELECT id FROM linux_inventory_snapshots WHERE host_key='native-ci-host' ORDER BY id DESC LIMIT 1
            """)).scalar_one()
            from patchbeacon.repository_inventory import endpoint
            from sqlalchemy import bindparam
            from sqlalchemy.dialects.postgresql import JSONB
            conn.execute(text("""INSERT INTO linux_repositories(snapshot_id,ordinal,repository_id,details)
                VALUES (:id,999999,\'browser-trust-ci\',:details)""").bindparams(bindparam("details",type_=JSONB)),
                dict(id=sid,details=dict(id="browser-trust-ci",enabled=True,endpoints=[endpoint("https://archive.ubuntu.com/ubuntu")],kind="deb",suite="noble",component="main")))
            aid=persist_assessment(conn,dict(snapshot_id=sid,assessed_at=datetime.now(timezone.utc).isoformat(),
                distribution="ubuntu",release="24.04",findings=[dict(package=XSS,architecture="amd64",
                    package_ordinal=0,cve="CVE-2025-1234",status="UNKNOWN",vendor_source="ci-fixture",
                    installed_version="1.0",fixed_version="1.1",repository_fix="UNKNOWN",
                    version_match="VERSION_UNDETERMINED",version_match_reason="installed_source_version_missing"),
                    dict(package="fixed-ci-package",architecture="amd64",package_ordinal=0,
                        cve="CVE-2025-1234",status="UNKNOWN",vendor_source="ci-fixture",
                        installed_version="1.1",fixed_version="1.1",repository_fix="UNKNOWN",version_match="FIX_MET"),
                    dict(package="python3-pip-whl",architecture="all",package_ordinal=0,
                        cve="CVE-2025-66471",status="UNKNOWN",vendor_source="ci-fixture",
                        installed_version="25.1.1+dfsg-1ubuntu2",fixed_version="25.1.1+dfsg-1ubuntu2+esm3",
                        repository_fix="UNKNOWN",fix_channel="UBUNTU_ESM_APPS",version_match="FIX_REQUIRES_UBUNTU_PRO",
                        version_match_reason="ubuntu_pro_fix_channel_required"),
                    dict(package="linux-image-7.0.0-56-generic",architecture="amd64",package_ordinal=0,
                        cve="CVE-2026-139137",status="UNKNOWN",vendor_source="ci-fixture",
                        installed_version="7.0.0-56.56",fixed_version=None,repository_fix="UNKNOWN",
                        version_match="FIX_IN_PROGRESS",version_match_reason="vendor_fix_in_progress"),
                    dict(package="amd64-microcode",architecture="amd64",package_ordinal=0,
                        cve="CVE-2026-40668",status="UNKNOWN",vendor_source="ci-fixture",
                        installed_version="3.20251202.1ubuntu1",fixed_version=None,repository_fix="UNKNOWN",
                        version_match="VENDOR_INVESTIGATING",version_match_reason="vendor_status_reference_version")]))
            conn.execute(text("""
                INSERT INTO notification_events(event_key,assessment_id,host_key,kind,cve,payload)
                VALUES ('frontend-ci-event',:aid,'native-ci-host','CVE_CANDIDATE','CVE-2025-1234','{}'::jsonb)
            """),{"aid":aid})
    finally:
        engine.dispose()

def login(page,user,password):
    page.get_by_label("Username",exact=True).fill(user)
    page.get_by_label("Password",exact=True).fill(password)
    page.get_by_label("Password",exact=True).press("Enter")
    expect(page.locator("#page-title")).to_have_text("Overview")
    expect(page.locator("#view")).to_have_attribute("aria-busy","false")

def navigate(page,name):
    page.locator("#nav").get_by_role("button",name=name,exact=True).click()
    expect(page.locator("#view")).to_have_attribute("aria-busy","false")

def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ["PATCHBEACON_DATABASE_URL"]==os.environ["PATCHBEACON_TEST_DATABASE_URL"]
    password=secrets.token_urlsafe(32)
    seed(password)
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        for name in ("test.key","known_hosts"):
            f=root/name;f.write_text("test-only fixture");f.chmod(0o600)
        script=("import sys,uvicorn; from pathlib import Path; from patchbeacon.api import create_app; "
                "p=Path(sys.argv[1]); uvicorn.run(create_app(ssh_root=p,policy_root=p),"
                "host='127.0.0.1',port=8765,access_log=False)")
        with subprocess.Popen([sys.executable,"-c",script,temp]) as proc:
            try:
                # Self-signed certificate is trusted only for this disposable test.
                for _ in range(60):
                    try:
                        with httpx.Client(verify=False,trust_env=False,timeout=2) as client:
                            if client.get(BASE+"/api/v1/health").status_code==200:
                                r=client.get(BASE+"/")
                                r.raise_for_status()
                                assert "script-src 'self'" in r.headers["content-security-policy"]
                                assert r.headers["x-content-type-options"]=="nosniff"
                                break
                    except httpx.HTTPError:
                        pass
                    if proc.poll() is not None:
                        raise RuntimeError("API exited")
                    time.sleep(.25)
                else:
                    raise RuntimeError("Apache/API startup failed")
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(headless=True)
                    context=browser.new_context(ignore_https_errors=True,viewport={"width":1440,"height":960})
                    page=context.new_page()
                    errors=[]
                    page.on("pageerror",lambda e:errors.append(str(e)))
                    # A failed module must visibly block credential submission.
                    broken=context.new_page()
                    broken.route("**/assets/app.js",lambda route:route.abort())
                    broken.goto(BASE+"/")
                    expect(broken.locator("#login-error")).to_contain_text("Frontend not ready")
                    expect(broken.get_by_label("Password",exact=True)).to_be_disabled()
                    expect(broken.get_by_role("button",name="Sign in",exact=True)).to_be_disabled()
                    broken.close()
                    page.goto(BASE+"/")
                    expect(page.get_by_label("Password",exact=True)).to_be_enabled()
                    expect(page.locator("#login-error")).to_be_empty()
                    login(page,"browser-admin",password)
                    screenshots=Path(os.environ["RUNNER_TEMP"])/"patchbeacon-ui"
                    screenshots.mkdir(exist_ok=True)
                    page.screenshot(path=screenshots/"01-overview-dark.png",full_page=True)
                    navigate(page,"Hosts")
                    expect(page.get_by_role("button",name="native-ci-host",exact=True)).to_be_visible()
                    page.get_by_role("button",name="Add host",exact=True).click()
                    dialog=page.locator("#modal")
                    for label,value in (("Host ID","browser-host"),("Hostname / IP","lab.example"),
                        ("SSH user","monitor"),("SSH key alias","test.key"),("Known-hosts alias","known_hosts")):
                        dialog.get_by_label(label,exact=True).fill(value)
                    dialog.get_by_label("Timeout (seconds, optional)",exact=True).fill("120")
                    dialog.get_by_role("button",name="Save",exact=True).click()
                    expect(page.locator("#page-title")).to_have_text("browser-host")
                    navigate(page,"Hosts")
                    row=page.locator("tr").filter(has_text="browser-host")
                    row.get_by_role("button",name="Edit host",exact=True).click()
                    expect(dialog.get_by_label("Timeout (seconds, optional)",exact=True)).to_have_value("120")
                    dialog.get_by_label("Interval (minutes)",exact=True).fill("60")
                    dialog.get_by_role("button",name="Save",exact=True).click()
                    expect(page.locator("#page-title")).to_have_text("browser-host")
                    navigate(page,"Hosts")
                    row=page.locator("tr").filter(has_text="browser-host")
                    expect(row).to_contain_text("60")
                    row.get_by_role("button",name="Request scan",exact=True).click()
                    expect(page.locator("#notice")).to_contain_text("queued")
                    expect(row.get_by_title("queued",exact=True)).to_be_visible()
                    # Simulate the worker consuming the request. The visible
                    # host list must refresh without a manual page reload.
                    engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
                    try:
                        with engine.begin() as conn:
                            conn.execute(text("UPDATE managed_hosts SET scan_requested=false WHERE host_key='browser-host'"))
                            conn.execute(text("""
                                INSERT INTO host_scan_runs(host_key,trigger,status,stage,error_code,finished_at,settings)
                                VALUES ('browser-host','manual','FAILED','storage_preflight','StorageLimitReached',now(),'{}'::jsonb)
                            """))
                    finally:
                        engine.dispose()
                    expect(row.get_by_title("FAILED",exact=True)).to_be_visible(timeout=12000)
                    # Store a completed scan with only an expected vendor limitation.
                    engine=make_engine(os.environ["PATCHBEACON_TEST_DATABASE_URL"])
                    try:
                        with engine.begin() as conn:
                            sid=conn.execute(text("""
                                INSERT INTO linux_inventory_snapshots(host_key,distribution,release,family,architecture,running_kernel,details)
                                VALUES ('browser-host','ubuntu','26.04','deb','x86_64','7.0','{}'::jsonb) RETURNING id
                            """)).scalar_one()
                            rid=conn.execute(text("""
                                INSERT INTO host_scan_runs(host_key,trigger,status,stage,snapshot_id,settings)
                                VALUES ('browser-host','manual','RUNNING','assessment',:s,'{}'::jsonb) RETURNING id
                            """),{"s":sid}).scalar_one()
                            from patchbeacon.scan_diagnostics import partial_reasons, display_status
                            f=dict(package_ordinal=0,package="fixture",architecture="amd64",cve="CVE-2099-8765",
                                   status="UNKNOWN",vendor_source="fixture",reason="unverified_vendor_product_stream",version_match="FIX_IN_PROGRESS")
                            report=dict(snapshot_id=sid,assessed_at=datetime.now(timezone.utc).isoformat(),
                                distribution="ubuntu",release="26.04",scope_rule_sources=["osv-ubuntu"],
                                feed_versions=[dict(source="osv-ubuntu",recently_checked=True)],findings=[f],
                                repository_observation=dict(mode="cache_only",issues=[],repositories=[]))
                            reasons=partial_reasons(report)
                            report.update(partial_reasons=reasons,scan_display_status=display_status("PARTIAL",reasons),
                                          known_limitation_rule_observations=1)
                            persist_assessment(conn,report,scan_run_id=rid)
                            conn.execute(text("UPDATE host_scan_runs SET status='PARTIAL',stage='done',finished_at=now() WHERE id=:r"),{"r":rid})
                    finally:
                        engine.dispose()
                    navigate(page,"Hosts")
                    expect(row.get_by_title("OK_WITH_LIMITATIONS",exact=True)).to_have_class(re.compile(r"\bgood\b"))
                    expect(row.get_by_text("Known limitations",exact=True)).to_be_visible()
                    expect(row.get_by_text("Work in progress: 1 CVEs",exact=True)).to_be_visible()
                    row.get_by_role("button",name="browser-host",exact=True).click()
                    expect(page.get_by_title("OK_WITH_LIMITATIONS",exact=True)).to_be_visible()
                    navigate(page,"Overview")
                    expect(page.locator("tr").filter(has_text="browser-host").get_by_title("OK_WITH_LIMITATIONS",exact=True)).to_be_visible()
                    navigate(page,"Hosts")
                    page.get_by_role("button",name="Add host",exact=True).click()
                    dialog.get_by_label("SSH authentication",exact=True).select_option("password")
                    expect(dialog.get_by_label("SSH key alias",exact=True)).not_to_be_visible()
                    expect(dialog.get_by_label("Known-hosts alias",exact=True)).not_to_be_visible()
                    for label,value in (("Host ID","browser-password-host"),("Hostname / IP","lab.example"),("SSH user","monitor"),("SSH password","browser-only-ssh-password"),("Verified host fingerprint (SHA256)","SHA256:"+"A"*43)):
                        dialog.get_by_label(label,exact=True).fill(value)
                    dialog.get_by_role("button",name="Save",exact=True).click()
                    expect(page.locator("#page-title")).to_have_text("browser-password-host")
                    navigate(page,"Hosts")
                    row=page.locator("tr").filter(has_text="browser-password-host")
                    row.get_by_role("button",name="Edit host",exact=True).click()
                    expect(dialog.get_by_label("SSH authentication",exact=True)).to_have_value("password")
                    expect(dialog.get_by_label("SSH password",exact=True)).to_have_value("")
                    dialog.get_by_role("button",name="Close",exact=True).click()
                    navigate(page,"CVE catalogue")
                    page.get_by_label("Published since (inclusive, UTC)",exact=True).fill("2099-01-01")
                    page.get_by_role("button",name="Filter",exact=True).click()
                    expect(page.get_by_text("Matching CVEs: 0",exact=True)).to_be_visible()
                    page.get_by_role("button",name="Clear filters",exact=True).click()
                    expect(page.locator("#view")).to_have_attribute("aria-busy","false")
                    navigate(page,"CVE findings")
                    page.get_by_label("CVE (optional)",exact=True).fill("CVE-2025-66471")
                    page.get_by_role("button",name="Filter",exact=True).click()
                    expect(page.get_by_title("FIX_REQUIRES_UBUNTU_PRO",exact=True)).to_be_visible()
                    expect(page.get_by_text("Ubuntu Pro – ESM Apps",exact=True)).to_be_visible()
                    page.get_by_label("CVE (optional)",exact=True).fill("CVE-2026-139137")
                    page.get_by_role("button",name="Filter",exact=True).click()
                    expect(page.get_by_title("FIX_IN_PROGRESS",exact=True)).to_have_text("Work in progress")
                    page.get_by_label("CVE (optional)",exact=True).fill("CVE-2026-40668")
                    page.get_by_role("button",name="Filter",exact=True).click()
                    expect(page.get_by_title("VENDOR_INVESTIGATING",exact=True)).to_have_text("Needs evaluation")
                    page.get_by_label("CVE (optional)",exact=True).fill("CVE-2025-1234")
                    page.get_by_role("button",name="Filter",exact=True).click()
                    expect(page.get_by_text(XSS+" / amd64",exact=True)).to_be_visible()
                    expect(page.get_by_text("Installed source package version unavailable",exact=True)).to_be_visible()
                    expect(page.get_by_text("fixed-ci-package / amd64",exact=True)).not_to_be_visible()
                    page.get_by_label("Finding visibility",exact=True).select_option("resolved")
                    page.get_by_role("button",name="Filter",exact=True).click()
                    expect(page.get_by_text("fixed-ci-package / amd64",exact=True)).to_be_visible()
                    expect(page.get_by_text(XSS+" / amd64",exact=True)).not_to_be_visible()
                    page.get_by_label("Finding visibility",exact=True).select_option("open")
                    page.get_by_role("button",name="Filter",exact=True).click()
                    expect(page.get_by_text(XSS+" / amd64",exact=True)).to_be_visible()
                    assert page.evaluate("window.pwned") is None
                    page.get_by_role("button",name="CVE-2025-1234",exact=True).click()
                    expect(dialog.get_by_text("CVE timeline",exact=True)).to_be_visible()
                    expect(dialog.get_by_role("link",name="Open official CVE record",exact=True)).to_have_attribute("href","https://www.cve.org/CVERecord?id=CVE-2025-1234")
                    expect(dialog.get_by_text("BSI / CERT-Bund advisories",exact=True)).to_be_visible()
                    dialog.get_by_role("button",name="Close",exact=True).click()
                    navigate(page,"Repositories")
                    native=page.locator("tr").filter(has_text="native-ci-host").first
                    native.get_by_role("button",name="Repositories",exact=True).click()
                    expect(page.get_by_role("heading",name="Package candidates",exact=True)).to_be_visible()
                    expect(page.get_by_role("heading",name="Distribution repositories",exact=True)).to_be_visible()
                    trustrow=page.locator("tr").filter(has_text="browser-trust-ci")
                    expect(trustrow.get_by_text("Trusted",exact=True)).to_be_visible()
                    expect(trustrow.get_by_text("Default policy",exact=True)).to_be_visible()
                    trustrow.get_by_role("button",name="Change trust decision",exact=True).click()
                    dialog.get_by_label("Administrative trust",exact=True).select_option("untrusted")
                    dialog.get_by_label("I confirm this repository decision",exact=True).check()
                    dialog.get_by_role("button",name="Save",exact=True).click()
                    expect(trustrow.get_by_text("Not trusted",exact=True)).to_be_visible()
                    trustrow.get_by_role("button",name="Change trust decision",exact=True).click()
                    dialog.get_by_label("Administrative trust",exact=True).select_option("trusted")
                    dialog.get_by_label("I confirm this repository decision",exact=True).check()
                    dialog.get_by_role("button",name="Save",exact=True).click()
                    expect(trustrow.get_by_text("Trusted",exact=True)).to_be_visible()
                    page.locator("#view").get_by_role("button",name="Packages",exact=True).click()
                    expect(page.locator("#view").get_by_role("heading",name="Packages",exact=True)).to_be_visible()
                    navigate(page,"Repositories")
                    page.get_by_role("button",name="Repository policy template",exact=True).click()
                    dialog.get_by_label("Visibility",exact=True).select_option("internal")
                    expect(dialog.get_by_label("Approved private CIDRs",exact=True)).to_be_visible()
                    for label,value in (("Repository ID","apt:test"),("Release","12"),
                        ("HTTPS repository root","https://repo.example.internal/apt"),("Configured endpoint","https://repo.example.internal/apt"),
                        ("Suite","bookworm"),("Component","main"),("Architecture","amd64"),
                        ("Public signing key path","/etc/patchbeacon/trusted-keys/test.asc"),
                        ("Primary fingerprints (comma-separated)","A"*40),("Approved private CIDRs","10.0.0.1/32")):
                        dialog.get_by_label(label,exact=True).fill(value)
                    dialog.get_by_role("button",name="Generate template",exact=True).click()
                    expect(dialog.get_by_label("TOML",exact=True)).to_have_value(re.compile(r"\[\[internal_repositories\]\]"))
                    dialog.get_by_role("button",name="Close",exact=True).click()
                    navigate(page,"Notifications")
                    expect(page.get_by_text("Possible CVE match",exact=True)).to_be_visible()
                    page.get_by_role("button",name="Notification channel template",exact=True).click()
                    dialog.get_by_label("Channel ID",exact=True).fill("security-ci")
                    dialog.get_by_label("Type",exact=True).select_option("webhook")
                    dialog.get_by_label("URL",exact=True).fill("https://alerts.example.org/pb")
                    dialog.get_by_label("HMAC secret file",exact=True).fill("/etc/patchbeacon/secrets/test-hmac")
                    dialog.get_by_role("button",name="Generate template",exact=True).click()
                    expect(dialog.get_by_label("TOML",exact=True)).to_have_value(re.compile(r'type = "webhook"'))
                    dialog.get_by_role("button",name="Close",exact=True).click()
                    navigate(page,"Users & roles")
                    page.get_by_role("button",name="Add user",exact=True).click()
                    dialog.get_by_label("Username",exact=True).fill("browser-created")
                    dialog.get_by_label("Password",exact=True).fill(password)
                    dialog.get_by_role("button",name="Save",exact=True).click()
                    expect(page.get_by_text("browser-created",exact=True)).to_be_visible()
                    page.locator("#language").select_option("de")
                    expect(page.locator("#page-title")).to_have_text("Benutzer & Rollen")
                    page.locator("#theme").click()
                    expect(page.locator("html")).to_have_attribute("data-theme","light")
                    page.set_viewport_size({"width":390,"height":844})
                    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
                    navigate(page,"Übersicht")
                    page.screenshot(path=screenshots/"02-overview-de-mobile.png",full_page=True)
                    # Tokens must not survive reload, and localStorage contains only preferences.
                    assert page.evaluate("Object.keys(localStorage).every(k=>['patchbeacon.theme','patchbeacon.language'].includes(k))")
                    page.locator("#language").select_option("en")
                    page.locator("#logout").click()
                    expect(page.locator("#login")).to_be_visible()
                    login(page,"browser-viewer",password)
                    navigate(page,"Hosts")
                    expect(page.get_by_role("button",name="Add host",exact=True)).to_have_count(0)
                    expect(page.get_by_role("button",name="Request scan",exact=True)).to_have_count(0)
                    expect(page.locator("#nav").get_by_role("button",name="Users & roles",exact=True)).to_have_count(0)
                    page.locator("#logout").click()
                    expect(page.locator("#login")).to_be_visible()
                    login(page,"browser-operator",password)
                    navigate(page,"Hosts")
                    expect(page.get_by_role("button",name="Request scan",exact=True).first).to_be_visible()
                    expect(page.get_by_role("button",name="Add host",exact=True)).to_have_count(0)
                    navigate(page,"My account")
                    page.get_by_label("Current password",exact=True).fill(password)
                    page.get_by_label("New password",exact=True).fill("Administrator")
                    page.get_by_label("Confirm new password",exact=True).fill("Administrator")
                    page.get_by_role("button",name="Change password",exact=True).click()
                    expect(page.get_by_text("The initial password Administrator cannot be reused.",exact=True)).to_be_visible()
                    new_password=secrets.token_urlsafe(32)
                    page.get_by_label("New password",exact=True).fill(new_password)
                    page.get_by_label("Confirm new password",exact=True).fill(password)
                    page.get_by_role("button",name="Change password",exact=True).click()
                    expect(page.get_by_text("The new passwords do not match.",exact=True)).to_be_visible()
                    page.get_by_label("Confirm new password",exact=True).fill(new_password)
                    page.get_by_role("button",name="Change password",exact=True).click()
                    expect(page.locator("#login")).to_be_visible()
                    login(page,"browser-operator",new_password)
                    page.reload()
                    expect(page.locator("#login")).to_be_visible()
                    assert not errors,errors
                    context.close();browser.close()
                    print("FRONTEND_BROWSER_OK apache_tls=1 roles=3 locales=2 host_crud=1 findings=1 xss_safe=1",flush=True)
            finally:
                proc.terminate()
                try:proc.wait(timeout=10)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()

if __name__=="__main__":
    main()
