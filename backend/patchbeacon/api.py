"""Versioned JSON API. Bind to loopback behind an HTTPS reverse proxy."""
from contextlib import asynccontextmanager
from datetime import date
from .cve_catalog import list_cves
from .cve_links import links_for_cve
from threading import BoundedSemaphore
from . import ssh_password
from pathlib import Path
from typing import Literal
import re
from fastapi import FastAPI, APIRouter, Depends, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import text
from sqlalchemy.exc import NoResultFound
from .config import load_settings
from .database import make_engine
from . import api_auth as auth
from .managed_hosts import HostConfig, register_host, set_enabled, list_hosts, SchedulerBusy
from .assessment_history import history, assessment_details, cve_history, finding_view_predicate
from .notifications import list_events, load_channels
from .repository_live import load_policy
from .repository_inventory import endpoint
from .repository_intelligence import load_report
from .repository_decisions import set_decision

Role=Literal["admin","operator","viewer"]
Status=Literal["VULNERABLE","PATCHED","NOT_AFFECTED","UNKNOWN"]
VersionMatch=Literal["FIX_NEEDED","FIX_REQUIRES_UBUNTU_PRO","FIX_NEEDED_UBUNTU_PRO","FIX_MET","VERSION_UNDETERMINED","VENDOR_STATUS_UNCLEAR",
    "VENDOR_INVESTIGATING","NO_FIX_AVAILABLE","FIX_DEFERRED","WILL_NOT_FIX","FIX_IN_PROGRESS"]
FindingView=Literal["open","actionable","unresolved","resolved","all"]
FILE=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

class StrictModel(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)

class Login(StrictModel):
    username:str=Field(min_length=1,max_length=64)
    password:SecretStr=Field(min_length=1,max_length=256)

class PasswordChange(StrictModel):
    old_password:SecretStr=Field(min_length=1,max_length=256)
    new_password:SecretStr=Field(min_length=12,max_length=256)

class UserCreate(StrictModel):
    username:str=Field(min_length=1,max_length=64)
    password:SecretStr=Field(min_length=12,max_length=256)
    role:Role

class UserUpdate(StrictModel):
    role:Role|None=None
    enabled:bool|None=None
    password:SecretStr|None=Field(default=None,min_length=12,max_length=256)

class HostInput(StrictModel):
    hostname:str=Field(min_length=1,max_length=253)
    username:str=Field(min_length=1,max_length=64)
    identity_file:str|None=Field(default=None,min_length=1,max_length=128)
    known_hosts:str|None=Field(default=None,min_length=1,max_length=128)
    auth_method:Literal["key","password"]="key"
    ssh_password:SecretStr|None=Field(default=None,min_length=1,max_length=1024)
    host_fingerprint:str|None=Field(default=None,max_length=50)
    port:int=Field(default=22,ge=1,le=65535)
    interval_minutes:int=Field(default=30,ge=5,le=10080)
    cache_only:bool=False
    live_policy:str|None=Field(default=None,max_length=128)
    verify_installed:int|None=Field(default=None,ge=1,le=1000)
    upstream_release:str|None=Field(default=None,max_length=32)
    scan_timeout_seconds:int|None=Field(default=None,ge=30,le=3600)

class HostKeyProbe(StrictModel):
    hostname:str=Field(min_length=1,max_length=253)
    port:int=Field(default=22,ge=1,le=65535)

class RepositoryDecision(StrictModel):
    decision:Literal['automatic','trusted','untrusted']

class HostState(StrictModel):
    enabled:bool

def approved_file(root,name):
    """Only locally provisioned basenames, never arbitrary file paths."""
    if not FILE.fullmatch(name):
        raise ValueError("Invalid local credential alias")
    try:
        root=root.resolve(strict=True)
    except OSError:
        raise ValueError('Credential directory unavailable') from None
    file=root/name
    if file.is_symlink() or not file.is_file() or file.resolve().parent!=root:
        raise ValueError("Unknown local credential alias")
    return str(file)

def create_app(engine=None,*,ssh_root=Path("/etc/patchbeacon/ssh"),
               policy_root=Path("/etc/patchbeacon/repository-policies")):
    owned=engine is None
    engine=engine if engine is not None else make_engine(load_settings().database_url)
    @asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            if owned:
                engine.dispose()
    app=FastAPI(title="PatchBeacon API",version="1.0",docs_url=None,redoc_url=None,
                openapi_url=None,lifespan=lifespan)
    router=APIRouter(prefix="/api/v1")
    bearer=HTTPBearer(auto_error=False)

    @app.middleware("http")
    async def protect(request:Request,call_next):
        # The reverse proxy also enforces a body size cap. Reject unbounded
        # bodies and cross-origin browser mutation requests (no CORS enabled).
        if request.method in ("POST","PUT","PATCH"):
            if request.headers.get("transfer-encoding"):
                return JSONResponse({"detail":"Streaming request bodies unsupported"},400)
            if request.headers.get("sec-fetch-site")=="cross-site":
                return JSONResponse({"detail":"Cross-site request denied"},403)
            length=request.headers.get("content-length")
            if length is None or not length.isascii() or not length.isdecimal():
                return JSONResponse({"detail":"Content-Length required"},411)
            if len(length)>8 or int(length)>32768:
                return JSONResponse({"detail":"Request too large"},413)
        response=await call_next(request)
        response.headers["Cache-Control"]="no-store"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["Referrer-Policy"]="no-referrer"
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request,exc):
        # Pydantic error input can contain passwords; never echo it.
        if request.url.path=="/api/v1/auth/password":
            return JSONResponse({"detail":"Invalid password request","code":"password_invalid"},422)
        return JSONResponse({"detail":"Invalid request"},422)

    @app.exception_handler(auth.AuthError)
    async def auth_error(request,exc):
        if isinstance(exc,auth.LoginLimited):
            return JSONResponse({"detail":"Too many login attempts"},429,headers={"Retry-After":"60"})
        return JSONResponse({"detail":"Authentication failed"},401,headers={"WWW-Authenticate":"Bearer"})

    @app.exception_handler(SchedulerBusy)
    @app.exception_handler(auth.Conflict)
    async def conflict(request,exc):
        return JSONResponse({"detail":"Resource busy or conflicting change"},409)

    @app.exception_handler(auth.PasswordPolicyError)
    async def password_policy(request,exc):
        code=str(exc)
        if code not in {"password_length","password_default","password_unchanged"}:
            code="password_invalid"
        return JSONResponse({"detail":"Invalid password","code":code},400)

    @app.exception_handler(ValueError)
    async def bad_value(request,exc):
        return JSONResponse({"detail":"Invalid operation"},400)

    @app.exception_handler(LookupError)
    @app.exception_handler(NoResultFound)
    async def not_found(request,exc):
        return JSONResponse({"detail":"Resource not found"},404)

    def session_principal(credentials:HTTPAuthorizationCredentials|None=Depends(bearer)):
        if credentials is None or credentials.scheme.lower()!="bearer":
            raise HTTPException(401,"Authentication required",headers={"WWW-Authenticate":"Bearer"})
        return auth.authenticate(engine,credentials.credentials)

    def principal(p=Depends(session_principal)):
        if p["must_change_password"]:
            raise HTTPException(403,"Initial password change required")
        return p

    def allow(*roles):
        def check(p=Depends(principal)):
            if p["role"] not in roles:
                raise HTTPException(403,"Forbidden")
            return p
        return check
    admin=allow("admin")
    operator=allow("admin","operator")

    def require_host(key):
        with engine.connect() as conn:
            if not conn.execute(text("SELECT EXISTS(SELECT 1 FROM managed_hosts WHERE host_key=:h)"),
                                {"h":key}).scalar_one():
                raise HTTPException(404,"Unknown managed host")

    def host_config(key,body):
        values=body.model_dump(exclude={"ssh_password"})
        if body.auth_method=="key":
            if body.ssh_password is not None or body.host_fingerprint is not None:
                raise ValueError("Unexpected password credentials")
            for field in ("identity_file","known_hosts"):
                if not values[field]:
                    raise ValueError("SSH key and known_hosts required")
                values[field]=approved_file(ssh_root,values[field])
        else:
            if body.identity_file is not None or body.known_hosts is not None:
                raise ValueError("Unexpected key files")
            ssh_password.validate_fingerprint(body.host_fingerprint)
            if body.ssh_password is not None:
                values["password_ciphertext"]=ssh_password.seal(body.ssh_password.get_secret_value(),
                    ssh_password.context(key,body.hostname,body.username,body.port,body.host_fingerprint))
        if values["live_policy"]:
            values["live_policy"]=approved_file(policy_root,values["live_policy"])
        return HostConfig(host_key=key,**values)

    @router.get("/health")
    def health():
        # No configuration/version details on the public health endpoint.
        return {"status":"ok"}

    @router.post("/auth/login")
    def login(body:Login):
        return auth.login(engine,body.username,body.password.get_secret_value())

    @router.get("/auth/me")
    def me(p=Depends(session_principal)):
        return {k:p[k] for k in ("username","role","must_change_password")}

    @router.post("/auth/logout")
    def logout(p=Depends(session_principal)):
        auth.logout(engine,p)
        return {"revoked":True}

    @router.post("/auth/password")
    def password(body:PasswordChange,p=Depends(session_principal)):
        auth.change_password(engine,p,body.old_password.get_secret_value(),body.new_password.get_secret_value())
        return {"changed":True,"reauthenticate":True}

    @router.get("/users")
    def users(limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(admin)):
        return auth.list_users(engine,limit=limit,offset=offset)

    @router.post("/users",status_code=201)
    def create_user(body:UserCreate,p=Depends(admin)):
        auth.create_user(engine,body.username,body.password.get_secret_value(),body.role,actor=p["username"])
        return {"username":body.username,"role":body.role}

    @router.patch("/users/{username}")
    def update_user(username:str,body:UserUpdate,p=Depends(admin)):
        auth.update_user(engine,username,role=body.role,enabled=body.enabled,
                         password=body.password.get_secret_value() if body.password is not None else None,
                         actor=p["username"])
        return {"updated":True}

    @router.get("/audit")
    def audit(limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(admin)):
        with engine.connect() as conn:
            return [dict(r) for r in conn.execute(text("""
                SELECT id,actor,action,target,created_at FROM api_audit
                ORDER BY id DESC LIMIT :limit OFFSET :offset
            """),dict(limit=limit,offset=offset)).mappings()]

    @router.get("/overview")
    def overview(p=Depends(principal)):
        with engine.connect() as conn:
            row=conn.execute(text("""
                SELECT count(*) AS hosts,count(*) FILTER (WHERE h.enabled) AS enabled_hosts,
                    count(*) FILTER (WHERE r.status='RUNNING') AS running_hosts,
                    count(*) FILTER (WHERE r.status='FAILED') AS failed_hosts,
                    count(*) FILTER (WHERE r.status='PARTIAL') AS partial_hosts,
                    count(*) FILTER (WHERE r.status='PARTIAL' AND sr.summary->>'scan_display_status'='OK_WITH_LIMITATIONS') AS limited_hosts,
                    count(*) FILTER (WHERE r.status='PARTIAL' AND COALESCE(sr.summary->>'scan_display_status','')<>'OK_WITH_LIMITATIONS') AS incomplete_hosts,
                    count(*) FILTER (WHERE h.scan_requested) AS queued_hosts,
                    count(*) FILTER (WHERE a.id IS NULL) AS never_assessed_hosts,
                    COALESCE(sum((a.status_counts->>'VULNERABLE')::bigint),0) AS vulnerable_rule_observations,
                    COALESCE(sum((a.status_counts->>'UNKNOWN')::bigint),0) AS unknown_rule_observations,
                    COALESCE(sum(GREATEST(0,COALESCE((a.status_counts->>'UNKNOWN')::bigint,0)-
                        COALESCE((a.summary->>'known_limitation_rule_observations')::bigint,0))),0) AS unresolved_rule_observations,
                    COALESCE(sum((a.summary->>'fix_needed_rule_observations')::bigint),0) AS fix_needed_rule_observations,
                    count(*) FILTER (WHERE a.id IS NOT NULL AND a.summary ? 'fix_needed_rule_observations') AS version_assessed_hosts
                FROM managed_hosts h
                LEFT JOIN LATERAL (SELECT id,status FROM host_scan_runs
                    WHERE host_key=h.host_key ORDER BY id DESC LIMIT 1) r ON true
                LEFT JOIN host_assessments sr ON sr.scan_run_id=r.id
                LEFT JOIN LATERAL (SELECT id,status_counts,summary FROM host_assessments
                    WHERE host_key=h.host_key ORDER BY id DESC LIMIT 1) a ON true
            """)).mappings().one()
        return dict(row,warning="Latest stored rule observations, not unique CVEs or current proof of safety.")

    @router.get("/hosts")
    def hosts(limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(principal)):
        return list_hosts(engine,limit=limit,offset=offset)

    probe_slots=BoundedSemaphore(4)

    @router.post("/ssh/host-key")
    def probe_host_key(body:HostKeyProbe,p=Depends(admin)):
        if not probe_slots.acquire(blocking=False):
            raise HTTPException(429,"SSH probe busy")
        try:
            return ssh_password.discover(body.hostname,body.port)
        except Exception:
            raise HTTPException(400,"SSH host key probe failed") from None
        finally:
            probe_slots.release()

    @router.get("/hosts/{host_key}/config")
    def read_host_config(host_key:str,p=Depends(admin)):
        with engine.connect() as conn:
            row=conn.execute(text("SELECT * FROM managed_hosts WHERE host_key=:h"),
                {"h":host_key}).mappings().one_or_none()
        if row is None:
            raise HTTPException(404,"Unknown managed host")
        result={key:row[key] for key in HostInput.model_fields if key!="ssh_password"}
        # Never disclose paths or allow CLI-provisioned paths outside the
        # approved directories to be silently replaced by the browser.
        for key,root in (("identity_file",ssh_root),("known_hosts",ssh_root),("live_policy",policy_root)):
            value=result[key]
            if value is not None:
                name=Path(value).name
                try:
                    if Path(approved_file(root,name))!=Path(value):
                        raise ValueError("Path outside approved directory")
                except ValueError:
                    raise HTTPException(409,"Host requires local configuration") from None
                result[key]=name
        return result

    @router.get("/findings")
    def findings(cve:str|None=None,host_key:str|None=None,status:Status|None=None,version_match:VersionMatch|None=None,finding_view:FindingView="all",
                 limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(principal)):
        if cve is not None and not CVE.fullmatch(cve):
            raise ValueError("Invalid CVE")
        with engine.connect() as conn:
            rows=conn.execute(text("""
                SELECT h.host_key,a.id AS assessment_id,a.assessed_at,f.details
                FROM managed_hosts h
                JOIN LATERAL (SELECT id,assessed_at FROM host_assessments
                    WHERE host_key=h.host_key ORDER BY id DESC LIMIT 1) a ON true
                JOIN host_assessment_finding_details f ON f.assessment_id=a.id
                WHERE (CAST(:host AS text) IS NULL OR h.host_key=:host)
                  AND (CAST(:cve AS text) IS NULL OR f.cve=:cve)
                  AND (CAST(:status AS text) IS NULL OR f.status=:status)
                  AND (CAST(:version_match AS text) IS NULL OR f.details->>'version_match'=:version_match)
                  AND """+finding_view_predicate("f.")+"""
                ORDER BY CASE WHEN f.details->>'version_match' IN ('FIX_NEEDED','FIX_REQUIRES_UBUNTU_PRO','FIX_NEEDED_UBUNTU_PRO','NO_FIX_AVAILABLE','FIX_DEFERRED','WILL_NOT_FIX','FIX_IN_PROGRESS') OR f.status='VULNERABLE' THEN 0 ELSE 1 END,h.host_key,f.ordinal LIMIT :limit OFFSET :offset
            """),dict(host=host_key,cve=cve,status=status,version_match=version_match,finding_view=finding_view,limit=limit,offset=offset)).mappings()
            return [dict(r) for r in rows]

    @router.post("/hosts/{host_key}",status_code=201)
    def add_host(host_key:str,body:HostInput,p=Depends(admin)):
        register_host(engine,host_config(host_key,body),actor=p["username"])
        return {"host_key":host_key,"registered":True}

    @router.put("/hosts/{host_key}")
    def replace_host(host_key:str,body:HostInput,p=Depends(admin)):
        require_host(host_key)
        register_host(engine,host_config(host_key,body),replace=True,actor=p["username"])
        return {"host_key":host_key,"updated":True}

    @router.patch("/hosts/{host_key}/state")
    def host_state(host_key:str,body:HostState,p=Depends(admin)):
        require_host(host_key)
        set_enabled(engine,host_key,body.enabled,actor=p["username"])
        return {"enabled":body.enabled}

    @router.post("/hosts/{host_key}/scan",status_code=202)
    def request_scan(host_key:str,p=Depends(operator)):
        with engine.begin() as conn:
            actor=conn.execute(text("SELECT role,enabled FROM api_users WHERE username=:u FOR SHARE"),
                               {"u":p["username"]}).mappings().one_or_none()
            if not actor or not actor["enabled"] or actor["role"] not in ("admin","operator"):
                raise HTTPException(403,"Forbidden")
            row=conn.execute(text("""
                SELECT enabled FROM managed_hosts WHERE host_key=:h FOR UPDATE
            """),{"h":host_key}).mappings().one_or_none()
            if row is None:
                raise HTTPException(404,"Unknown managed host")
            if not row["enabled"]:
                raise HTTPException(409,"Host disabled")
            conn.execute(text("UPDATE managed_hosts SET scan_requested=true WHERE host_key=:h"),{"h":host_key})
            auth.audit(conn,p["username"],"host.scan.request",host_key)
        return {"host_key":host_key,"queued":True}

    @router.get("/hosts/{host_key}/history")
    def host_history(host_key:str,limit:int=Query(50,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(principal)):
        require_host(host_key)
        return history(engine,host_key,limit=limit,offset=offset)

    @router.get("/hosts/{host_key}/cves/{cve}")
    def timeline(host_key:str,cve:str,limit:int=Query(50,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(principal)):
        require_host(host_key)
        return cve_history(engine,host_key,cve,limit=limit,offset=offset)

    @router.get("/assessments/{assessment_id}")
    def assessment(assessment_id:int,cve:str|None=None,status:Status|None=None,version_match:VersionMatch|None=None,finding_view:FindingView="all",
                   limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(principal)):
        return assessment_details(engine,assessment_id,cve=cve,status=status,version_match=version_match,finding_view=finding_view,limit=limit,offset=offset)

    @router.get("/snapshots/{snapshot_id}/packages")
    def packages(snapshot_id:int,limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(principal)):
        with engine.connect() as conn:
            if not conn.execute(text("SELECT EXISTS(SELECT 1 FROM linux_inventory_snapshots WHERE id=:id)"),
                                {"id":snapshot_id}).scalar_one():
                raise HTTPException(404,"Unknown snapshot")
            return [dict(r) for r in conn.execute(text("""
                SELECT ordinal,name,version,architecture,source_name,source_version,vendor
                FROM linux_inventory_packages WHERE snapshot_id=:id ORDER BY ordinal
                LIMIT :limit OFFSET :offset
            """),dict(id=snapshot_id,limit=limit,offset=offset)).mappings()]

    @router.get("/snapshots/{snapshot_id}/repositories")
    def repositories(snapshot_id:int,p=Depends(principal)):
        with engine.connect() as conn:
            report=load_report(conn,snapshot_id)
        if report is None:
            raise HTTPException(404,"No repository observation")
        return report

    @router.put("/snapshots/{snapshot_id}/repositories/{ordinal}/trust")
    def repository_trust(snapshot_id:int,ordinal:int,body:RepositoryDecision,p=Depends(admin)):
        return set_decision(engine,snapshot_id,ordinal,body.decision,p["username"])

    @router.get("/cves")
    def cve_catalog(since:date|None=None,cve:str|None=None,include_undated:bool=False,
                    limit:int=Query(50,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(principal)):
        if cve is not None and not CVE.fullmatch(cve):
            raise ValueError("Invalid CVE")
        return list_cves(engine,since=since,cve=cve,include_undated=include_undated,limit=limit,offset=offset)

    @router.get("/cves/{cve}/links")
    def cve_links(cve:str,assessment_id:int|None=Query(None,ge=1),p=Depends(principal)):
        return links_for_cve(engine,cve,assessment_id=assessment_id)

    @router.get("/cves/{cve}/advisories")
    def advisories(cve:str,limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(principal)):
        if not CVE.fullmatch(cve):
            raise ValueError("Invalid CVE")
        with engine.connect() as conn:
            return [dict(r) for r in conn.execute(text("""
                SELECT DISTINCT p.name AS provider,a.tracking_id,r.id AS revision_id,
                    r.version,r.release_date
                FROM revision_vulnerabilities v
                JOIN advisory_revisions r ON r.id=v.revision_id
                JOIN advisories a ON a.id=r.advisory_id JOIN providers p ON p.id=a.provider_id
                WHERE v.cve_id=:cve ORDER BY r.release_date DESC,r.id DESC
                LIMIT :limit OFFSET :offset
            """),dict(cve=cve,limit=limit,offset=offset)).mappings()]

    @router.get("/configuration/repositories")
    def configured_repositories(p=Depends(admin)):
        path=Path("/etc/patchbeacon/repository-trust.toml")
        policies,budget,docker,official=load_policy(path if path.is_file() else None)
        # Expose only selected non-secret metadata. No file paths, passwords,
        # private URL paths, credential aliases or raw configuration.
        rows=[dict(repository_id=x["repository_id"],visibility=x["visibility"],
                   distribution=x["distribution"],release=x["release"],
                   origin=endpoint(x["base_url"])["origin"],
                   fingerprints=x["fingerprints"],host_keys=x.get("host_keys",[]))
              for x in policies]
        return dict(policies=rows,max_artifacts=budget,builtin_docker=docker,builtin_distribution=official)

    @router.get("/configuration/notifications")
    def configured_notifications(p=Depends(admin)):
        channels=load_channels()
        return [dict(id=c["id"],type=c["type"],language=c.get("language","en"),
                     events=c["events"],host_keys=c.get("host_keys",[]),
                     include_existing=c.get("include_existing",False))
                for c in channels]

    @router.get("/notifications")
    def notifications(host_key:str|None=None,limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),p=Depends(principal)):
        return list_events(engine,host_key=host_key,limit=limit,offset=offset)

    @router.get("/openapi.json")
    def schema(p=Depends(principal)):
        return app.openapi()

    app.include_router(router)
    return app
